#!/usr/bin/env python3
"""
Unicorn emulation harness for native-analysis (the DETERMINISTIC half of emulation —
references/emulation.md). Focused on Android ARM targets (arm64, arm32, thumb).

The split, deliberately:
  * JUDGMENT (you + Ghidra, NOT this script): WHICH slice to run, its start/stop addresses,
    the initial register/memory state to seed, which calls/syscalls to stub and with what
    return, and WHAT THE RESULT MEANS.
  * DETERMINISTIC (this script): Unicorn mechanics — load the ELF's PT_LOAD segments at a
    bias, apply EVERY Android relocation form (RELA/REL, RELR, Android-packed APS2, and the
    symbol-based JUMP_SLOT/GLOB_DAT/ABS64 → a per-import return-stub arena so imported calls
    don't crash), seed registers / stack / a thread pointer (TPIDR), provide a fake
    JavaVM/JNIEnv vtable to capture RegisterNatives, handle unpack syscalls and per-syscall
    stubs, serve a seedable virtual file for openat/read (so env self-checks read the
    content you choose, not garbage) and stop cleanly on a self-terminate (abort/exit/kill),
    distinguish svc from brk/bkpt traps by interrupt number, enforce caps, and read back
    registers/memory. WHAT to feed those files is JUDGMENT (the `emu_env_seed` decision).

Everything here is GENERIC: nothing is specialised to any one target. You point it at an
arbitrary `.so` and a start address; the mechanics are driven entirely by the ELF and your
JSON spec.

This is prescribed tooling on bytes extracted from the target, so it sits OUTSIDE the locked
`adhoc_script` decision (AGENTS.md). Unicorn is optional (`optional_tool_install`): if it is
not importable in the current interpreter, this re-execs into the tools venv recorded in
`.mcp-tools/venv.conf` (if that one has it); otherwise it prints the install hint and exits.

Honest limit: unmapped memory accesses stop the run and report `fault.addr` so you can seed
them — the harness never invents data. A run that hits the instruction/time cap without
reaching `stop` is reported as `status: "incomplete"` (never "ok"). Always verify emulated
values against the binary before reporting them (`no_fabrication`).

SPEC (JSON, from --spec FILE or stdin):
{
  "arch": "arm64",                                     // arm64 | arm32 | thumb
  "code": {"addr":"0x10000","bytes_hex":"..."},        // or {"addr":..,"file":"abs/path.bin"}
                                                       //   (optional when "elf_file" is given)
  "maps":  [{"addr":"0x20000","size":"0x4000","perms":"rw"}],
  "mem":   [{"addr":"0x20000","bytes_hex":"05"}],
  "regs":  {"x1":"0x20000"},                           // also: "tls" (TPIDR_EL0 / TPIDRURO)
  "stack": {"addr":"0x7f000000","size":"0x20000"},
  "start": "0x10000", "stop": "0x1000c",
  "count": 100000, "timeout_ms": 5000,

  // Load a whole library (maps every PT_LOAD at load_bias and applies ALL relocations):
  "elf_file": "/abs/path/libfoo.so", "load_bias": "0x400000",
  "stub_imports": true,     // undefined/imported symbols → a per-symbol ret-stub (logged)
  "relocs": [{"offset":"0x7cc670","type":"relative","base":"0x400000","addend":"0x1d77a0"}],

  // Fake JavaVM/JNIEnv trap table (captures RegisterNatives, FindClass, etc.):
  "fake_jni": false, "inject_jni": false, "jni_entry": "vm",   // "vm" (JNI_OnLoad) | "env"
  "jni_base": "0x5f000000", "jni_stub_rets": {"215":"0x0"},

  // Syscall & trap handling:
  "stub_svc": false, "svc_ret": "0x0",
  "svc_stubs": {"56":"0x3"},                           // per-syscall return override (w8/r7)
  "svc_mode": "unpack",                                // bump-alloc mmap/mprotect/munmap/madvise
  "stub_brk": false,                                   // keep false to stop cleanly on brk/bkpt

  // Lean VFS — seed what openat/read see so env self-checks don't read garbage & abort.
  // What to feed is the `emu_env_seed` policy decision (ask the user first). abort/exit/
  // kill/__stack_chk_fail stop the run cleanly ("status":"halted") naming the last file read.
  "files": {"/proc/self/maps": {"file":"/abs/fake_maps.txt"},
            "/data/.../x.jrn": {"bytes_hex":"ff43.."}, "/system/bin/su": "enoent"},
  "files_default": "enoent",                           // unlisted path: "enoent" | "empty"

  "stub_calls": [{"addr":"0x..","ret":"0x0"}],         // force-return at a callee; args logged
  "trace": false,
  "read_regs": ["x0"],
  "read_mem":  [{"addr":"0x20000","size":64}]
}
"""

from __future__ import annotations

import argparse
import json
import os
import struct
import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

try:
    from jni_tools import ENV_SLOTS as _JNI_ENV_SLOTS, VM_SLOTS as _JNI_VM_SLOTS
except Exception:  # pragma: no cover - defensive fallback if jni_tools moves
    _JNI_ENV_SLOTS = {
        "DefineClass": 5, "FindClass": 6, "ExceptionClear": 17, "NewGlobalRef": 21,
        "GetObjectClass": 31, "GetMethodID": 33, "GetFieldID": 94,
        "GetStaticMethodID": 113, "GetStaticFieldID": 144, "NewStringUTF": 167,
        "GetStringUTFChars": 169, "RegisterNatives": 215, "UnregisterNatives": 216,
        "ExceptionCheck": 228,
    }
    _JNI_VM_SLOTS = {
        "DestroyJavaVM": 3, "AttachCurrentThread": 4, "DetachCurrentThread": 5,
        "GetEnv": 6, "AttachCurrentThreadAsDaemon": 7,
    }

ENV_SLOT_NAMES = {idx: name for name, idx in _JNI_ENV_SLOTS.items()}
VM_SLOT_NAMES = {idx: name for name, idx in _JNI_VM_SLOTS.items()}

INSTALL_HINT = ("Unicorn is not installed (optional dependency). Install it to emulate:\n"
                "  pip install unicorn       # or: ./install.sh --tools-venv <path>\n"
                "This is the `optional_tool_install` decision — ask/skip per policy.")

PAGE = 0x1000
MAX_TRACE_STORE = 20000
MAX_TRACE_OUT = 200
MAX_REG_NATIVES = 4096
MAX_CALL_LOG = 4096

# Verified ELF relocation type constants (<elf.h> / AArch64 & ARM ABI).
R_AARCH64_ABS64 = 0x101      # 257:  S + A
R_AARCH64_GLOB_DAT = 0x401   # 1025: S
R_AARCH64_JUMP_SLOT = 0x402  # 1026: S
R_AARCH64_RELATIVE = 0x403   # 1027: Δ(B) + A
R_ARM_ABS32 = 0x02           # 2:  S + A
R_ARM_GLOB_DAT = 0x15        # 21: S
R_ARM_JUMP_SLOT = 0x16       # 22: S
R_ARM_RELATIVE = 0x17        # 23: Δ(B) + A

# Dynamic-section tags we read.
DT_NULL, DT_PLTRELSZ, DT_HASH = 0, 2, 4
DT_RELA, DT_RELASZ, DT_RELAENT = 7, 8, 9
DT_REL, DT_RELSZ, DT_RELENT = 17, 18, 19
DT_PLTREL, DT_JMPREL = 20, 23
DT_SYMTAB, DT_STRTAB, DT_SYMENT = 6, 5, 11
DT_RELR, DT_RELRSZ, DT_RELRENT = 36, 35, 37
DT_ANDROID_REL, DT_ANDROID_RELSZ = 0x6000000F, 0x60000010
DT_ANDROID_RELA, DT_ANDROID_RELASZ = 0x60000011, 0x60000012
DT_ANDROID_RELR, DT_ANDROID_RELRSZ, DT_ANDROID_RELRENT = 0x6FFFE000, 0x6FFFE001, 0x6FFFE003

# Syscall numbers for svc_mode="unpack" (verified against svc_tools.py).
_UNPACK_SYSCALLS = {
    "arm64": {"mmap": 222, "mprotect": 226, "munmap": 215, "madvise": 233},
    "arm32": {"mmap": 192, "mprotect": 125, "munmap": 91, "madvise": 220},
    "thumb": {"mmap": 192, "mprotect": 125, "munmap": 91, "madvise": 220},
}
MAP_FIXED = 0x10  # Linux mmap flags bit (arch-independent on arm/arm64)

# Lean VFS + process-control syscalls (verified against svc_tools.py). These let emulated
# code that inspects its environment (open/read a file, uname, then abort/kill on mismatch)
# read content the USER seeds, and let a self-terminate stop the run cleanly + legibly,
# instead of the code reading garbage and crashing. WHAT to feed is the `emu_env_seed`
# policy decision — this layer is only the mechanism.
_FILE_SYSCALLS = {
    "arm64": {"openat": 56, "openat2": 437, "read": 63, "pread64": 67, "close": 57, "lseek": 62},
    "arm32": {"open": 5, "openat": 322, "openat2": 437, "read": 3, "pread64": 180, "close": 6, "lseek": 19},
}
_FILE_SYSCALLS["thumb"] = _FILE_SYSCALLS["arm32"]
_HALT_SYSCALLS = {
    "arm64": {"exit": 93, "exit_group": 94, "kill": 129, "tkill": 130, "tgkill": 131},
    "arm32": {"exit": 1, "exit_group": 248, "kill": 37, "tkill": 238, "tgkill": 268},
}
_HALT_SYSCALLS["thumb"] = _HALT_SYSCALLS["arm32"]
# Imported libc functions that never return (terminate the process). Emulation stops
# cleanly AT the call instead of letting a noreturn stub fall through into garbage.
_HALT_IMPORTS = frozenset({
    "abort", "exit", "_exit", "_Exit", "__stack_chk_fail",
    "__assert", "__assert2", "__assert_fail", "__fortify_fatal",
})
_ASSERT_LIKE = frozenset({"abort", "__stack_chk_fail", "__assert", "__assert2",
                          "__assert_fail", "__fortify_fatal"})
ENOENT = 2


def _reexec_into_tools_venv_if_needed() -> None:
    """If Unicorn isn't importable here but the recorded tools venv has it, re-exec there.

    This is why the skills can call `python3 emu_tools.py` directly: install.sh records the
    optional-tools venv in .mcp-tools/venv.conf, and we transparently hop into it.
    """
    try:
        import unicorn  # noqa: F401
        return
    except ImportError:
        pass
    if os.environ.get("ANDRE_EMU_NO_REEXEC"):
        return
    home = os.environ.get("ANDRE_HOME")
    roots = [Path(home) if home else None, Path(__file__).resolve().parents[3]]
    for root in roots:
        if not root:
            continue
        conf = root / ".mcp-tools" / "venv.conf"
        if not conf.is_file():
            continue
        for line in conf.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("TOOLS_VENV="):
                raw = line.split("=", 1)[1].strip().strip('"').strip("'")
                py = Path(raw).expanduser() / "bin" / "python"
                if py.is_file() and os.path.realpath(py) != os.path.realpath(sys.executable):
                    os.environ["ANDRE_EMU_NO_REEXEC"] = "1"  # guard against loops
                    os.execv(str(py), [str(py), os.path.abspath(__file__), *sys.argv[1:]])
    return


def _i(v) -> int:
    """Accept an int or a '0x..'/decimal string."""
    return v if isinstance(v, int) else int(str(v), 0)


def _mask(width: int) -> int:
    return (1 << (width * 8)) - 1


def _perms(s: str, U):
    p = 0
    if "r" in s:
        p |= U.UC_PROT_READ
    if "w" in s:
        p |= U.UC_PROT_WRITE
    if "x" in s:
        p |= U.UC_PROT_EXEC
    return p or U.UC_PROT_ALL


def _load_bytes(obj: dict) -> bytes:
    if "bytes_hex" in obj:
        return bytes.fromhex(obj["bytes_hex"].replace(" ", "").replace("\n", ""))
    if "file" in obj:
        with open(obj["file"], "rb") as f:
            return f.read()
    raise ValueError("code/mem entry needs 'bytes_hex' or 'file'")


def _ascii_lossy(data: bytes) -> str:
    return "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in data)


def _read_cstr(uc, addr: int, max_len: int = 512) -> str | None:
    if addr == 0:
        return None
    buf = bytearray()
    for off in range(max_len):
        try:
            b = uc.mem_read(addr + off, 1)[0]
        except Exception:
            break
        if b == 0:
            break
        buf.append(b)
    return buf.decode("utf-8", errors="replace")


def _uleb(data: bytes, pos: int) -> tuple[int, int]:
    val = shift = 0
    while True:
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _sleb(data: bytes, pos: int) -> tuple[int, int]:
    val = shift = 0
    while True:
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            if b & 0x40:
                val |= -(1 << shift)
            return val, pos


# ---------------------------------------------------------------------------
# ELF image parser (pure stdlib) — PT_LOAD segments, dynamic info, symbols,
# and EVERY relocation encoding Android uses. Generic for any ARM .so.
# ---------------------------------------------------------------------------
class ElfImage:
    def __init__(self, path: str):
        with open(path, "rb") as f:
            self.data = f.read()
        d = self.data
        if len(d) < 52 or d[:4] != b"\x7fELF":
            raise ValueError(f"not an ELF file: {path}")
        self.ei_class, ei_data = d[4], d[5]
        if ei_data != 1:
            raise ValueError("only little-endian ELF files are supported")
        if self.ei_class not in (1, 2):
            raise ValueError(f"unsupported ELF class: {self.ei_class}")
        self.is64 = self.ei_class == 2
        self.ptr = 8 if self.is64 else 4
        self.loads: list[tuple[int, int, int, int, int]] = []  # (vaddr, memsz, off, filesz, flags)
        dyn_off = dyn_sz = None
        if self.is64:
            e_phoff = struct.unpack_from("<Q", d, 32)[0]
            e_phentsize, e_phnum = struct.unpack_from("<HH", d, 54)
            for i in range(e_phnum):
                p = e_phoff + i * e_phentsize
                p_type, p_flags, p_off, p_va, _pa, p_fsz, p_msz, _al = struct.unpack_from("<IIQQQQQQ", d, p)
                if p_type == 1:
                    self.loads.append((p_va, p_msz, p_off, p_fsz, p_flags))
                elif p_type == 2:
                    dyn_off, dyn_sz = p_off, p_fsz
        else:
            e_phoff = struct.unpack_from("<I", d, 28)[0]
            e_phentsize, e_phnum = struct.unpack_from("<HH", d, 42)
            for i in range(e_phnum):
                p = e_phoff + i * e_phentsize
                p_type, p_off, p_va, _pa, p_fsz, p_msz, p_flags, _al = struct.unpack_from("<IIIIIIII", d, p)
                if p_type == 1:
                    self.loads.append((p_va, p_msz, p_off, p_fsz, p_flags))
                elif p_type == 2:
                    dyn_off, dyn_sz = p_off, p_fsz
        self.dyn: dict[int, int] = {}
        if dyn_off is not None:
            step = 16 if self.is64 else 8
            fmt = "<Qq" if self.is64 else "<Ii"
            for pos in range(dyn_off, dyn_off + dyn_sz, step):
                tag, val = struct.unpack_from(fmt, d, pos)
                if tag == DT_NULL:
                    break
                # Later duplicate tags (rare) do not overwrite the first.
                self.dyn.setdefault(tag, val & _mask(self.ptr))

    def vaddr_to_off(self, va: int) -> int | None:
        for vaddr, _msz, off, fsz, _fl in self.loads:
            if vaddr <= va < vaddr + fsz:
                return off + (va - vaddr)
        return None

    def segments(self, bias: int):
        """Yield (load_addr, bytes_with_bss, perms_str) for every PT_LOAD."""
        for vaddr, memsz, off, filesz, flags in self.loads:
            chunk = bytearray(self.data[off:off + filesz])
            if memsz > filesz:
                chunk.extend(b"\x00" * (memsz - filesz))
            perms = ("r" if flags & 4 else "") + ("w" if flags & 2 else "") + ("x" if flags & 1 else "")
            yield bias + vaddr, bytes(chunk), perms or "r"

    def _sym(self, index: int) -> tuple[str, int, int]:
        """Return (name, st_value, st_shndx) for dynsym[index]."""
        symtab = self.dyn.get(DT_SYMTAB)
        strtab = self.dyn.get(DT_STRTAB)
        syment = self.dyn.get(DT_SYMENT, 24 if self.is64 else 16)
        if symtab is None or strtab is None:
            return "", 0, 0
        so = self.vaddr_to_off(symtab)
        to = self.vaddr_to_off(strtab)
        if so is None or to is None:
            return "", 0, 0
        e = so + index * syment
        if self.is64:
            st_name, _info, _other, st_shndx, st_value, _sz = struct.unpack_from("<IBBHQQ", self.data, e)
        else:
            st_name, st_value, _sz, _info, _other, st_shndx = struct.unpack_from("<IIIBBH", self.data, e)
        end = self.data.index(b"\x00", to + st_name)
        return self.data[to + st_name:end].decode("utf-8", "replace"), st_value, st_shndx

    def relocations(self, bias: int):
        """Return (relative_patches, symbol_relocs, skipped).

        relative_patches: [(target_va, width, value)] — fully computed, bias applied.
        symbol_relocs:    [(target_va, width, sym_name, defined_value_or_None, addend)].
        skipped:          {reason: count} for anything genuinely unsupported (never guessed).
        """
        d = self.data
        patches: list[tuple[int, int, int]] = []
        symrelocs: list[tuple[int, int, str, int | None, int]] = []
        skipped: dict[str, int] = {}
        w = self.ptr
        rel_type = R_AARCH64_RELATIVE if self.is64 else R_ARM_RELATIVE
        abs_types = {R_AARCH64_ABS64, R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT} if self.is64 \
            else {R_ARM_ABS32, R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT}

        def emit(r_offset: int, r_type: int, r_sym: int, addend, explicit_addend: bool):
            tgt = bias + r_offset
            if r_type == rel_type:
                if explicit_addend:
                    val = bias + addend
                else:
                    off = self.vaddr_to_off(r_offset)
                    if off is None:
                        skipped["relative_target_unmapped"] = skipped.get("relative_target_unmapped", 0) + 1
                        return
                    base_val = int.from_bytes(d[off:off + w], "little")
                    val = bias + base_val
                patches.append((tgt, w, val & _mask(w)))
            elif r_type in abs_types:
                name, st_value, st_shndx = self._sym(r_sym)
                defined = (bias + st_value) if st_shndx != 0 else None
                symrelocs.append((tgt, w, name, defined, addend or 0))
            elif r_type == 0:
                pass  # R_*_NONE
            else:
                k = hex(r_type)
                skipped[k] = skipped.get(k, 0) + 1

        def walk_rela(va, sz, ent):
            off = self.vaddr_to_off(va)
            if off is None:
                skipped["rela_unmapped"] = skipped.get("rela_unmapped", 0) + 1
                return
            for pos in range(off, off + sz, ent):
                if self.is64:
                    r_offset, r_info, r_addend = struct.unpack_from("<QQq", d, pos)
                    emit(r_offset, r_info & 0xFFFFFFFF, r_info >> 32, r_addend, True)
                else:
                    r_offset, r_info, r_addend = struct.unpack_from("<IIi", d, pos)
                    emit(r_offset, r_info & 0xFF, r_info >> 8, r_addend, True)

        def walk_rel(va, sz, ent):
            off = self.vaddr_to_off(va)
            if off is None:
                skipped["rel_unmapped"] = skipped.get("rel_unmapped", 0) + 1
                return
            for pos in range(off, off + sz, ent):
                if self.is64:
                    r_offset, r_info = struct.unpack_from("<QQ", d, pos)
                    emit(r_offset, r_info & 0xFFFFFFFF, r_info >> 32, 0, False)
                else:
                    r_offset, r_info = struct.unpack_from("<II", d, pos)
                    emit(r_offset, r_info & 0xFF, r_info >> 8, 0, False)

        def walk_relr(va, sz):
            off = self.vaddr_to_off(va)
            if off is None:
                skipped["relr_unmapped"] = skipped.get("relr_unmapped", 0) + 1
                return
            where = 0
            for pos in range(off, off + sz, w):
                entry = int.from_bytes(d[pos:pos + w], "little")
                if entry & 1 == 0:
                    where = bias + entry
                    src = self.vaddr_to_off(where - bias)
                    if src is not None:
                        patches.append((where, w, (bias + int.from_bytes(d[src:src + w], "little")) & _mask(w)))
                    where += w
                else:
                    bits = entry >> 1
                    addr = where
                    i = 0
                    while bits:
                        if bits & 1:
                            src = self.vaddr_to_off(addr + i * w - bias)
                            if src is not None:
                                patches.append((addr + i * w, w,
                                                (bias + int.from_bytes(d[src:src + w], "little")) & _mask(w)))
                        bits >>= 1
                        i += 1
                    where += (w * 8 - 1) * w

        def walk_android_packed(va, sz, rela: bool):
            off = self.vaddr_to_off(va)
            if off is None:
                skipped["android_packed_unmapped"] = skipped.get("android_packed_unmapped", 0) + 1
                return
            blob = d[off:off + sz]
            if blob[:4] != b"APS2":
                skipped["android_packed_bad_magic"] = skipped.get("android_packed_bad_magic", 0) + 1
                return
            p = 4
            total, p = _sleb(blob, p)
            offset, p = _sleb(blob, p)
            addend = 0
            done = 0
            while done < total:
                group_sz, p = _sleb(blob, p)
                group_flags, p = _sleb(blob, p)
                g_by_off = bool(group_flags & 1)
                g_by_info = bool(group_flags & 2)
                g_by_add = bool(group_flags & 4)
                g_has_add = bool(group_flags & 8)
                group_off_delta = group_info = 0
                if g_by_off:
                    group_off_delta, p = _sleb(blob, p)
                if g_by_info:
                    group_info, p = _sleb(blob, p)
                if g_by_add and g_has_add:
                    group_addend, p = _sleb(blob, p)
                    addend = group_addend
                for _ in range(group_sz):
                    if g_by_off:
                        offset += group_off_delta
                    else:
                        delta, p = _sleb(blob, p)
                        offset += delta
                    info = group_info
                    if not g_by_info:
                        info, p = _sleb(blob, p)
                    if g_has_add:
                        if not g_by_add:
                            da, p = _sleb(blob, p)
                            addend += da
                    else:
                        addend = 0
                    if self.is64:
                        emit(offset, info & 0xFFFFFFFF, info >> 32, addend if rela else 0, rela)
                    else:
                        emit(offset, info & 0xFF, info >> 8, addend if rela else 0, rela)
                    done += 1

        dyn = self.dyn
        if DT_RELA in dyn:
            walk_rela(dyn[DT_RELA], dyn.get(DT_RELASZ, 0), dyn.get(DT_RELAENT, 24))
        if DT_REL in dyn:
            walk_rel(dyn[DT_REL], dyn.get(DT_RELSZ, 0), dyn.get(DT_RELENT, 8))
        if DT_JMPREL in dyn:
            pltrel = dyn.get(DT_PLTREL)
            ent = (24 if self.is64 else 12) if pltrel == DT_RELA else (16 if self.is64 else 8)
            (walk_rela if pltrel == DT_RELA else walk_rel)(dyn[DT_JMPREL], dyn.get(DT_PLTRELSZ, 0), ent)
        if DT_RELR in dyn:
            walk_relr(dyn[DT_RELR], dyn.get(DT_RELRSZ, 0))
        if DT_ANDROID_RELR in dyn:
            walk_relr(dyn[DT_ANDROID_RELR], dyn.get(DT_ANDROID_RELRSZ, 0))
        if DT_ANDROID_RELA in dyn:
            walk_android_packed(dyn[DT_ANDROID_RELA], dyn.get(DT_ANDROID_RELASZ, 0), True)
        if DT_ANDROID_REL in dyn:
            walk_android_packed(dyn[DT_ANDROID_REL], dyn.get(DT_ANDROID_RELSZ, 0), False)
        return patches, symrelocs, skipped


def parse_elf_relative_relocs(elf_path: str, arch: str, load_bias: int):
    """Back-compat shim: (relative_patches, skipped_by_type). Symbol relocs folded into skipped
    counts only, since callers of this old signature did not consume them."""
    img = ElfImage(elf_path)
    patches, symrelocs, skipped = img.relocations(load_bias)
    for _t, _w, _name, defined, _a in symrelocs:
        key = "symbol_defined" if defined is not None else "symbol_import"
        skipped[key] = skipped.get(key, 0) + 1
    return patches, skipped


def _regmap(arch: str):
    a64 = __import__("unicorn.arm64_const", fromlist=["x"])
    a32 = __import__("unicorn.arm_const", fromlist=["x"])
    m: dict[str, int] = {}
    if arch == "arm64":
        for n in range(31):
            m[f"x{n}"] = getattr(a64, f"UC_ARM64_REG_X{n}")
            m[f"w{n}"] = getattr(a64, f"UC_ARM64_REG_X{n}")  # masked to 32-bit on read/write
        m.update(sp=a64.UC_ARM64_REG_SP, pc=a64.UC_ARM64_REG_PC,
                 lr=a64.UC_ARM64_REG_X30, fp=a64.UC_ARM64_REG_X29)
        tls = getattr(a64, "UC_ARM64_REG_TPIDR_EL0", None)
        if tls is not None:
            m["tls"] = tls
    elif arch in ("arm32", "thumb"):
        for n in range(13):
            m[f"r{n}"] = getattr(a32, f"UC_ARM_REG_R{n}")
        m.update(sp=a32.UC_ARM_REG_SP, lr=a32.UC_ARM_REG_LR, pc=a32.UC_ARM_REG_PC)
        # TPIDRURO (CP15 c13) is the Android TLS/stack-guard register on arm32.
        tls = getattr(a32, "UC_ARM_REG_C13_C0_3", None)
        if tls is not None:
            m["tls"] = tls
    return m


def _ret_reg(arch: str) -> str:
    return "x0" if arch == "arm64" else "r0"


def _arg_regs(arch: str) -> list[str]:
    return ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"] if arch == "arm64" \
        else ["r0", "r1", "r2", "r3"]


def _nr_reg(arch: str) -> str:
    return "w8" if arch == "arm64" else "r7"


def _classify_intr(uc, arch: str, pc: int, intno) -> str:
    """Classify an interrupt as 'svc', 'brk', or 'intr'. Unicorn reports the interrupt number
    first (svc=2, brk/bkpt prefetch-abort=7); fall back to decoding the faulting instruction."""
    if intno == 2:
        return "svc"
    if intno == 7:
        return "brk"
    try:
        if arch == "arm64":
            insn = int.from_bytes(uc.mem_read(pc, 4), "little")
            if (insn & 0xFFE0001F) == 0xD4000001:
                return "svc"
            if (insn & 0xFFE0001F) == 0xD4200000:
                return "brk"
        elif arch == "arm32":
            insn = int.from_bytes(uc.mem_read(pc, 4), "little")
            if (insn & 0x0F000000) == 0x0F000000:
                return "svc"
            if (insn & 0x0FF000F0) == 0x01200070:
                return "brk"
        elif arch == "thumb":
            insn = int.from_bytes(uc.mem_read(pc & ~1, 2), "little")
            if (insn & 0xFF00) == 0xDF00:
                return "svc"
            if (insn & 0xFF00) == 0xBE00:
                return "brk"
    except Exception:
        pass
    return "intr"


def run(spec: dict) -> dict:
    try:
        import unicorn as U
    except ImportError:
        return {"ok": False, "status": "unicorn-not-installed", "error": "unicorn-not-installed",
                "hint": INSTALL_HINT}

    arch = spec.get("arch", "arm64").lower()
    arch_mode = {
        "arm64": (U.UC_ARCH_ARM64, U.UC_MODE_ARM),
        "arm32": (U.UC_ARCH_ARM, U.UC_MODE_ARM),
        "thumb": (U.UC_ARCH_ARM, U.UC_MODE_THUMB),
    }
    if arch not in arch_mode:
        raise ValueError(f"unsupported arch {arch!r}; supported: arm64, arm32, thumb")

    ptr_size = 8 if arch == "arm64" else 4
    ptr_fmt = "<Q" if ptr_size == 8 else "<I"
    uc = U.Uc(*arch_mode[arch])
    regs = _regmap(arch)
    arg_names = _arg_regs(arch)
    ret_key = regs[_ret_reg(arch)]

    mapped: list[tuple[int, int]] = []

    def ensure(addr: int, size: int, perms: str):
        start = addr & ~(PAGE - 1)
        end = (addr + max(size, 1) + PAGE - 1) & ~(PAGE - 1)
        pg = start
        while pg < end:
            if not any(lo <= pg < hi for lo, hi in mapped):
                uc.mem_map(pg, PAGE, _perms(perms, U))
                mapped.append((pg, pg + PAGE))
            pg += PAGE

    def write(addr: int, data: bytes, perms: str = "rw"):
        ensure(addr, len(data), perms)
        uc.mem_write(addr, data)

    # 0) Whole-library load: map every PT_LOAD at load_bias with real bytes + bss.
    elf_img = None
    load_bias = _i(spec.get("load_bias", 0))
    if spec.get("elf_file"):
        elf_img = ElfImage(spec["elf_file"])
        for seg_addr, seg_bytes, seg_perms in elf_img.segments(load_bias):
            # Map as rwx so decrypt-in-place / self-patching loaders work; perms recorded for info.
            write(seg_addr, seg_bytes, "rwx")

    # 1) Memory regions: explicit maps, code (rwx), stack (rw), seed targets (rw)
    for mp in spec.get("maps", []):
        ensure(_i(mp["addr"]), _i(mp.get("size", PAGE)), mp.get("perms", "rwx"))

    code = spec.get("code")
    if code is not None:
        code_bytes = _load_bytes(code)
        code_addr = _i(code["addr"])
        write(code_addr, code_bytes, "rwx")
    elif elf_img is not None:
        code_addr = load_bias  # start is an absolute VA into the loaded image
    else:
        raise ValueError("spec needs 'code' (or 'elf_file' to load a whole library)")

    st = spec.get("stack", {"addr": 0x7F000000, "size": 0x20000})
    st_addr, st_size = _i(st["addr"]), _i(st["size"])
    ensure(st_addr, st_size, "rw")
    sp = st_addr + st_size - 0x1000
    uc.reg_write(regs["sp"], sp)

    for seed in spec.get("mem", []):
        write(_i(seed["addr"]), _load_bytes(seed), "rw")

    # 1b) Relocations — from elf_file (all encodings) and/or an explicit list.
    reloc_report: dict | None = None
    import_arena = _i(spec.get("import_arena", 0x6A000000))
    ret_insn = (b"\xc0\x03\x5f\xd6" if arch == "arm64"
                else (b"\x70\x47" if arch == "thumb" else b"\x1e\xff\x2f\xe1"))
    thumb_bit = 1 if arch == "thumb" else 0
    import_stub_names: dict[int, str] = {}   # stub addr -> symbol name
    stub_imports = spec.get("stub_imports", True)

    if spec.get("elf_file") or spec.get("relocs"):
        applied = 0
        by_type: dict[str, int] = {}
        skipped: dict[str, int] = {}
        imports_resolved = 0
        symbols_defined = 0
        if elf_img is not None:
            patches, symrelocs, elf_skipped = elf_img.relocations(load_bias)
            rel_key = hex(R_AARCH64_RELATIVE if arch == "arm64" else R_ARM_RELATIVE)
            for tgt, width, val in patches:
                write(tgt, val.to_bytes(width, "little"))
                applied += 1
                by_type[rel_key] = by_type.get(rel_key, 0) + 1
            # Symbol relocs: defined → the symbol's own address; imported → a per-symbol ret stub.
            stub_for: dict[str, int] = {}
            next_stub = import_arena
            for tgt, width, name, defined, addend in symrelocs:
                if defined is not None:
                    val = (defined + addend) & _mask(width)
                    symbols_defined += 1
                elif stub_imports:
                    if name not in stub_for:
                        write(next_stub, ret_insn, "rwx")
                        stub_for[name] = next_stub | thumb_bit
                        import_stub_names[next_stub] = name or f"import_{hex(next_stub)}"
                        next_stub += max(len(ret_insn), 8)
                    val = stub_for[name]
                    imports_resolved += 1
                else:
                    skipped["unresolved_import"] = skipped.get("unresolved_import", 0) + 1
                    continue
                write(tgt, val.to_bytes(width, "little"))
                applied += 1
            for k, v in elf_skipped.items():
                skipped[k] = skipped.get(k, 0) + v
        for r in spec.get("relocs", []):
            rtype = str(r.get("type", "relative")).lower()
            base = _i(r.get("base", load_bias))
            tgt = base + _i(r["offset"]) if r.get("offset_is_rva", True) else _i(r["offset"])
            width = 8 if (arch == "arm64" and rtype != "abs32") else 4
            if rtype == "relative":
                addend = _i(r["addend"]) if "addend" in r else int.from_bytes(uc.mem_read(tgt, width), "little")
                val = (base + addend) & _mask(width)
            elif rtype in ("abs64", "abs32", "glob_dat", "jump_slot"):
                if "symbol" not in r:
                    raise ValueError(f"reloc type {rtype!r} requires explicit 'symbol' value (never guessed)")
                val = (_i(r["symbol"]) + _i(r.get("addend", 0))) & _mask(width)
            else:
                raise ValueError(f"unknown reloc type {rtype!r}")
            write(tgt, val.to_bytes(width, "little"))
            applied += 1
            by_type[rtype] = by_type.get(rtype, 0) + 1
        reloc_report = {"count": applied, "by_type": by_type, "skipped": skipped,
                        "imports_stubbed": imports_resolved, "symbols_defined": symbols_defined}

    # 1c) Thread pointer (TPIDR). Real prologues read the stack guard from TLS immediately.
    tls_base = _i(spec.get("tls_base", 0x6B000000))
    want_tls = ("tls" in spec.get("regs", {})) or spec.get("fake_jni") or spec.get("elf_file") or ("tls_base" in spec)
    if want_tls and "tls" in regs:
        ensure(tls_base, 0x1000, "rw")
        uc.reg_write(regs["tls"], tls_base)

    # 1d) Optional fake JavaVM / JNIEnv vtable trap table
    jni_state: dict | None = None
    vm_stub_map: dict[int, int] = {}
    env_stub_map: dict[int, int] = {}
    jni_stub_rets: dict[str, int] = {str(k).lower(): _i(v) for k, v in spec.get("jni_stub_rets", {}).items()}
    if spec.get("fake_jni"):
        jni_base = _i(spec.get("jni_base", 0x5F000000))
        vm_ptr = jni_base + 0x000
        env_ptr = jni_base + 0x010
        vm_table = jni_base + 0x100
        env_table = jni_base + 0x200
        vm_stubs = jni_base + 0x1000
        env_stubs = jni_base + 0x2000
        str_arena = jni_base + 0x4000
        ensure(jni_base, 0x8000, "rwx")
        uc.mem_write(vm_ptr, struct.pack(ptr_fmt, vm_table))
        uc.mem_write(env_ptr, struct.pack(ptr_fmt, env_table))
        stride = len(ret_insn)
        for idx in range(16):
            stub_addr = vm_stubs + idx * stride
            uc.mem_write(stub_addr, ret_insn)
            uc.mem_write(vm_table + idx * ptr_size, struct.pack(ptr_fmt, stub_addr | thumb_bit))
            vm_stub_map[stub_addr] = idx
        for idx in range(256):
            stub_addr = env_stubs + idx * stride
            uc.mem_write(stub_addr, ret_insn)
            uc.mem_write(env_table + idx * ptr_size, struct.pack(ptr_fmt, stub_addr | thumb_bit))
            env_stub_map[stub_addr] = idx
        jni_state = {
            "vm_ptr": vm_ptr, "env_ptr": env_ptr, "next_handle": 0x60000000,
            "handles": {}, "str_cursor": str_arena, "calls": [],
            "register_natives": [], "unmodeled_slots": [],
        }

    # 2) Seed registers (after everything above so explicit regs always win)
    if jni_state and spec.get("inject_jni"):
        entry_kind = spec.get("jni_entry", "vm").lower()
        target_ptr = jni_state["vm_ptr"] if entry_kind == "vm" else jni_state["env_ptr"]
        uc.reg_write(regs[arg_names[0]], target_ptr)
    for name, val in spec.get("regs", {}).items():
        key = name.lower()
        if key not in regs:
            if key == "tls":
                continue  # this build of Unicorn lacks the TPIDR alias; already best-effort above
            raise ValueError(f"unknown register {name!r} for {arch}")
        ival = _i(val)
        if arch == "arm64" and key.startswith("w"):
            ival &= 0xFFFFFFFF
        uc.reg_write(regs[key], ival)

    state: dict = {
        "fault": None, "intr": None, "trace": [], "trace_cap_hit": False,
        "svc": [], "svc_counts": {}, "mmap_cursor": _i(spec.get("mmap_arena", 0x68000000)),
        "mmap_ops": [], "stub_calls": [], "import_calls": [],
        "halt": None, "files": {"opened": [], "unseeded": []},
    }

    # 3) Hooks
    def h_unmapped(uc_, access, address, size, value, _ud):
        state["fault"] = {
            "addr": hex(address), "size": size, "access": int(access),
            "pc": hex(uc_.reg_read(regs["pc"])),
        }
        return False

    uc.hook_add(U.UC_HOOK_MEM_UNMAPPED, h_unmapped)

    svc_stubs: dict[int, int] = {_i(k): _i(v) for k, v in spec.get("svc_stubs", {}).items()}
    svc_mode = spec.get("svc_mode")
    want_svc = bool(spec.get("stub_svc")) or bool(svc_stubs) or (svc_mode == "unpack")
    stub_brk = bool(spec.get("stub_brk"))
    default_svc_ret = _i(spec.get("svc_ret", 0))
    nr_key = regs[_nr_reg(arch)]
    unpack_nrs = _UNPACK_SYSCALLS[arch]

    # Lean virtual-file layer (the `emu_env_seed` mechanism). `files` maps an exact path to
    # what the code should read there: {"bytes_hex": "..."} / {"file": "/abs"} to seed
    # content, "empty" to open but read nothing (EOF), or "enoent" to fail the open. A path
    # not in `files` falls back to `files_default` ("enoent" by default, or "empty"). The
    # agent must have resolved the emu_env_seed decision with the user before seeding fake
    # content — this code does not decide what is realistic.
    vfs_spec = spec.get("files", {}) or {}
    files_default = str(spec.get("files_default", "enoent")).lower()
    file_nrs = _FILE_SYSCALLS[arch]
    halt_nrs = _HALT_SYSCALLS[arch]
    _fds: dict[int, dict] = {}
    _next_fd = [3]
    _MASK = (1 << (64 if arch == "arm64" else 32)) - 1

    def _vfs_lookup(path: str):
        """(found, data) for an opened path, honouring `files` then `files_default`."""
        prov = vfs_spec.get(path, "\0default")
        if prov == "\0default":
            prov = files_default
        if prov == "enoent":
            return (False, b"")
        if prov == "empty":
            return (True, b"")
        if isinstance(prov, dict):
            return (True, _load_bytes(prov))
        raise ValueError(f"files[{path!r}] must be a dict (bytes_hex/file), 'empty', or 'enoent'")

    def _last_env_path():
        touched = state["files"]["opened"] or state["files"]["unseeded"]
        return touched[-1].get("path") if touched else None

    def _advance_past_trap(uc_):
        pc = uc_.reg_read(regs["pc"])
        step = 2 if (arch == "thumb") else 4
        uc_.reg_write(regs["pc"], pc + step)

    def h_intr(uc_, intno, _ud):
        pc = uc_.reg_read(regs["pc"])
        kind = _classify_intr(uc_, arch, pc, intno)
        if kind != "svc":
            if stub_brk:
                state["svc"].append({"kind": kind, "intno": int(intno), "pc": hex(pc), "ret": hex(default_svc_ret)})
                uc_.reg_write(ret_key, default_svc_ret)
                _advance_past_trap(uc_)   # don't re-execute the same trap forever
                return
            state["intr"] = {"kind": kind, "intno": int(intno), "pc": hex(pc)}
            uc_.emu_stop()
            return

        nr = uc_.reg_read(nr_key) & 0xFFFFFFFF
        state["svc_counts"][str(nr)] = state["svc_counts"].get(str(nr), 0) + 1

        if nr in svc_stubs:
            ret_val = svc_stubs[nr]
            uc_.reg_write(ret_key, ret_val)
            state["svc"].append({"kind": "svc", "nr": nr, "pc": hex(pc), "ret": hex(ret_val), "via": "svc_stubs"})
            return

        if svc_mode == "unpack":
            a0 = uc_.reg_read(regs[arg_names[0]])
            a1 = uc_.reg_read(regs[arg_names[1]])
            a2 = uc_.reg_read(regs[arg_names[2]])
            a3 = uc_.reg_read(regs[arg_names[3]])
            if nr == unpack_nrs["mmap"]:
                length = max((a1 + PAGE - 1) & ~(PAGE - 1), PAGE)
                # Honour MAP_FIXED (arg3 flags) + an explicit hint address; else bump-allocate.
                if a0 and (int(a3) & MAP_FIXED):
                    addr = a0 & ~(PAGE - 1)
                else:
                    addr = state["mmap_cursor"]
                    state["mmap_cursor"] += length
                ensure(addr, length, "rwx")
                uc_.reg_write(ret_key, addr)
                state["mmap_ops"].append({"op": "mmap", "addr": hex(addr), "len": hex(length),
                                          "prot": hex(a2), "fixed": bool(int(a3) & MAP_FIXED)})
                return
            if nr == unpack_nrs["mprotect"]:
                prot = int(a2) & 7
                try:
                    uc_.mem_protect(a0 & ~(PAGE - 1), max((a1 + PAGE - 1) & ~(PAGE - 1), PAGE), prot or U.UC_PROT_ALL)
                except U.UcError:
                    pass
                uc_.reg_write(ret_key, 0)
                state["mmap_ops"].append({"op": "mprotect", "addr": hex(a0), "len": hex(a1), "prot": hex(a2)})
                return
            if nr == unpack_nrs["munmap"]:
                uc_.reg_write(ret_key, 0)
                state["mmap_ops"].append({"op": "munmap", "addr": hex(a0), "len": hex(a1)})
                return
            if nr == unpack_nrs["madvise"]:
                uc_.reg_write(ret_key, 0)
                return

        # Lean VFS: file I/O the code uses to inspect its environment (seeded via `files`).
        if nr in file_nrs.values():
            a = [uc_.reg_read(regs[arg_names[i]]) for i in range(4)]
            if nr in (file_nrs.get("openat"), file_nrs.get("openat2"), file_nrs.get("open")):
                path = _read_cstr(uc_, a[0] if nr == file_nrs.get("open") else a[1]) or ""
                found, data = _vfs_lookup(path)
                if found:
                    fd = _next_fd[0]
                    _next_fd[0] += 1
                    _fds[fd] = {"path": path, "data": data, "pos": 0}
                    uc_.reg_write(ret_key, fd)
                    state["files"]["opened"].append({"path": path, "fd": fd, "len": len(data)})
                    state["svc"].append({"kind": "svc", "nr": nr, "pc": hex(pc), "name": "openat",
                                         "path": path, "ret": fd, "served": len(data)})
                else:
                    uc_.reg_write(ret_key, (-ENOENT) & _MASK)
                    if path not in [u["path"] for u in state["files"]["unseeded"]]:
                        state["files"]["unseeded"].append({"path": path, "ret": "-ENOENT"})
                    state["svc"].append({"kind": "svc", "nr": nr, "pc": hex(pc), "name": "openat",
                                         "path": path, "ret": "-ENOENT (unseeded)"})
                return
            if nr in (file_nrs.get("read"), file_nrs.get("pread64")):
                fd, buf, cnt = a[0], a[1], a[2]
                f = _fds.get(fd)
                if f is None:
                    uc_.reg_write(ret_key, 0)  # unknown fd → EOF, never derail
                else:
                    pos = a[3] if nr == file_nrs.get("pread64") else f["pos"]
                    chunk = f["data"][pos:pos + cnt]
                    if chunk:
                        uc_.mem_write(buf, bytes(chunk))
                    if nr != file_nrs.get("pread64"):
                        f["pos"] = pos + len(chunk)
                    uc_.reg_write(ret_key, len(chunk))
                return
            if nr == file_nrs.get("close"):
                _fds.pop(a[0], None)
                uc_.reg_write(ret_key, 0)
                return
            if nr == file_nrs.get("lseek"):
                f = _fds.get(a[0])
                if f is None:
                    uc_.reg_write(ret_key, (-ENOENT) & _MASK)
                else:
                    off = a[1] - (1 << 64) if a[1] >= (1 << 63) else a[1]
                    base = {0: 0, 1: f["pos"], 2: len(f["data"])}.get(a[2], 0)
                    f["pos"] = max(0, base + off)
                    uc_.reg_write(ret_key, f["pos"])
                return

        # Process-control syscalls: stop cleanly + labelled (usually an anti-tamper reaction).
        if nr in halt_nrs.values():
            name = next(k for k, v in halt_nrs.items() if v == nr)
            state["halt"] = {"kind": name, "via": f"syscall {nr} ({name})", "pc": hex(pc),
                             "last_file": _last_env_path()}
            state["svc"].append({"kind": "svc", "nr": nr, "pc": hex(pc), "name": name, "halt": True})
            uc_.emu_stop()
            return

        if want_svc:
            uc_.reg_write(ret_key, default_svc_ret)
            state["svc"].append({"kind": "svc", "nr": nr, "pc": hex(pc), "ret": hex(default_svc_ret)})
            return

        state["intr"] = {"kind": "svc", "nr": nr, "intno": int(intno), "pc": hex(pc)}
        uc_.emu_stop()

    uc.hook_add(U.UC_HOOK_INTR, h_intr)

    def _args(uc_, n=4):
        return [hex(uc_.reg_read(regs[arg_names[i]])) for i in range(min(n, len(arg_names)))]

    def _new_handle(kind: str, value) -> int:
        assert jni_state is not None
        h = jni_state["next_handle"]
        jni_state["next_handle"] += 0x10
        jni_state["handles"][h] = {"kind": kind, "value": value}
        return h

    def _handle_jni_vm(uc_, idx: int):
        assert jni_state is not None
        name = VM_SLOT_NAMES.get(idx, f"vm_slot_{idx}")
        a1 = uc_.reg_read(regs[arg_names[1]])
        override = jni_stub_rets.get(str(idx))
        if override is None:
            override = jni_stub_rets.get(name.lower())
        ret_val = 0 if override is None else override
        entry: dict = {"table": "JavaVM", "slot": idx, "name": name, "caller_lr": hex(uc_.reg_read(regs["lr"]))}
        if override is None and name in ("GetEnv", "AttachCurrentThread", "AttachCurrentThreadAsDaemon") and a1 != 0:
            write(a1, struct.pack(ptr_fmt, jni_state["env_ptr"]))
            entry["out_env_ptr"] = hex(jni_state["env_ptr"])
            ret_val = 0
        jni_state["calls"].append(entry)
        uc_.reg_write(ret_key, ret_val)

    def _handle_jni_env(uc_, idx: int):
        assert jni_state is not None
        name = ENV_SLOT_NAMES.get(idx)
        a1 = uc_.reg_read(regs[arg_names[1]])
        a2 = uc_.reg_read(regs[arg_names[2]])
        a3 = uc_.reg_read(regs[arg_names[3]])
        entry: dict = {
            "table": "JNIEnv", "slot": idx, "name": name or f"env_slot_{idx}",
            "caller_lr": hex(uc_.reg_read(regs["lr"])),
        }
        override = jni_stub_rets.get(str(idx))
        if override is None and name:
            override = jni_stub_rets.get(name.lower())
        # An explicit override always wins, even for a modelled slot.
        if override is not None:
            entry["override_ret"] = hex(override)
            entry["args"] = _args(uc_)
            jni_state["calls"].append(entry)
            uc_.reg_write(ret_key, override)
            return

        ret_val = 0
        if name == "FindClass":
            cls = _read_cstr(uc_, a1)
            ret_val = _new_handle("jclass", cls)
            entry["class"] = cls
            entry["ret_handle"] = hex(ret_val)
        elif name == "RegisterNatives":
            cls_info = jni_state["handles"].get(a1, {})
            cls_name = cls_info.get("value") if isinstance(cls_info.get("value"), str) else hex(a1)
            count = min(int(a3 & 0xFFFFFFFF), MAX_REG_NATIVES)
            stride = 24 if arch == "arm64" else 12
            row_fmt = "<QQQ" if arch == "arm64" else "<III"
            entries = []
            for i in range(count):
                try:
                    raw_row = uc_.mem_read(a2 + i * stride, stride)
                    n_ptr, s_ptr, fn_ptr = struct.unpack(row_fmt, raw_row)
                    rec: dict = {
                        "class": cls_name,
                        "name": _read_cstr(uc_, n_ptr),
                        "signature": _read_cstr(uc_, s_ptr),
                        "fn_ptr": hex(fn_ptr),
                    }
                    if arch in ("arm32", "thumb") and (fn_ptr & 1):
                        rec["thumb"] = True
                    entries.append(rec)
                    jni_state["register_natives"].append(rec)
                except Exception as exc:
                    entries.append({"error": str(exc), "index": i})
                    break
            entry["class"] = cls_name
            entry["methods_ptr"] = hex(a2)
            entry["count"] = count
            entry["methods"] = entries
        elif name in ("GetMethodID", "GetStaticMethodID", "GetFieldID", "GetStaticFieldID"):
            cls_info = jni_state["handles"].get(a1, {})
            cls_name = cls_info.get("value") if isinstance(cls_info.get("value"), str) else hex(a1)
            m_name = _read_cstr(uc_, a2)
            m_sig = _read_cstr(uc_, a3)
            ret_val = _new_handle("memberID", {"class": cls_name, "name": m_name, "signature": m_sig})
            entry.update(class_name=cls_name, member=m_name, signature=m_sig, ret_handle=hex(ret_val))
        elif name == "NewStringUTF":
            s = _read_cstr(uc_, a1)
            ret_val = _new_handle("jstring", s)
            entry.update(string=s, ret_handle=hex(ret_val))
        elif name == "GetStringUTFChars":
            s_info = jni_state["handles"].get(a1, {})
            s = s_info.get("value") if s_info.get("kind") == "jstring" else None
            if s is not None:
                raw_s = s.encode("utf-8") + b"\x00"
                ret_val = jni_state["str_cursor"]
                write(ret_val, raw_s)
                jni_state["str_cursor"] += (len(raw_s) + 15) & ~15
                if a2 != 0:
                    write(a2, b"\x00")
                entry.update(string=s, ret_ptr=hex(ret_val))
            else:
                entry["note"] = f"handle {hex(a1)} not in fake_jni string table"
        elif name == "NewGlobalRef":
            ret_val = a1
        elif name == "GetObjectClass":
            ret_val = a1
        elif name in ("ExceptionCheck", "ExceptionClear", "UnregisterNatives"):
            ret_val = 0
        else:
            entry["args"] = _args(uc_)
            if idx not in jni_state["unmodeled_slots"]:
                jni_state["unmodeled_slots"].append(idx)
        jni_state["calls"].append(entry)
        uc_.reg_write(ret_key, ret_val)

    stubs = {_i(s["addr"]): _i(s.get("ret", 0)) for s in spec.get("stub_calls", [])}
    want_trace = bool(spec.get("trace"))
    hook_code = bool(stubs) or want_trace or bool(jni_state) or bool(import_stub_names)
    if hook_code:
        lr_key = regs["lr"]

        def _ret_from(uc_, ret_val):
            uc_.reg_write(ret_key, ret_val)
            uc_.reg_write(regs["pc"], uc_.reg_read(lr_key))

        def h_code(uc_, address, size, _ud):
            if want_trace:
                if len(state["trace"]) < MAX_TRACE_STORE:
                    state["trace"].append({"addr": hex(address), "size": size})
                else:
                    state["trace_cap_hit"] = True
            base = address & ~1
            if vm_stub_map and base in vm_stub_map:
                _handle_jni_vm(uc_, vm_stub_map[base])
                return
            if env_stub_map and base in env_stub_map:
                _handle_jni_env(uc_, env_stub_map[base])
                return
            if import_stub_names and base in import_stub_names:
                sym = import_stub_names[base]
                if len(state["import_calls"]) < MAX_CALL_LOG:
                    state["import_calls"].append({"symbol": sym,
                                                  "args": _args(uc_), "caller_lr": hex(uc_.reg_read(lr_key))})
                if sym in _HALT_IMPORTS:
                    # noreturn libc call — stop cleanly rather than let a 0-stub fall through.
                    state["halt"] = {"kind": "abort" if sym in _ASSERT_LIKE else sym,
                                     "via": f"import {sym}", "pc": hex(address),
                                     "last_file": _last_env_path()}
                    uc_.emu_stop()
                    return
                _ret_from(uc_, 0)
                return
            if address in stubs or base in stubs:
                ret_val = stubs.get(address, stubs.get(base, 0))
                if len(state["stub_calls"]) < MAX_CALL_LOG:
                    state["stub_calls"].append({"addr": hex(base), "ret": hex(ret_val),
                                                "args": _args(uc_), "caller_lr": hex(uc_.reg_read(lr_key))})
                _ret_from(uc_, ret_val)

        uc.hook_add(U.UC_HOOK_CODE, h_code)

    # 4) Run with safety caps
    start = _i(spec.get("start", code_addr))
    if arch == "thumb":
        start |= 1
    has_stop = "stop" in spec
    stop = _i(spec["stop"]) if has_stop else 0
    count = _i(spec.get("count", 1_000_000))
    timeout_us = _i(spec.get("timeout_ms", 5000)) * 1000
    status, err = "ok", None
    try:
        uc.emu_start(start, stop, timeout=timeout_us, count=count)
    except U.UcError as e:
        if state["fault"]:
            status, err = "unmapped-access", "stopped at an unmapped access — map/seed it (see 'fault')"
        else:
            status, err = "uc-error", str(e)

    end_pc = uc.reg_read(regs["pc"])
    if state["fault"] and status == "ok":
        status = "unmapped-access"
    if state.get("halt") and status == "ok":
        h = state["halt"]
        status = "halted"
        err = (f"emulated code self-terminated via {h['via']} at {h['pc']}"
               + (f", right after reading {h['last_file']!r}" if h.get("last_file") else "")
               + ". This is usually an anti-tamper/anti-analysis reaction to an unseeded "
                 "environment, not an engine failure. Resolve the `emu_env_seed` decision with "
                 "the user: seed the file(s) it reads via \"files\" (fabricated content or a real "
                 "capture), set a benign \"files_default\", or patch/skip the check in Ghidra and "
                 "re-run. See references/emulation.md.")
    if state["intr"] and status in ("ok",):
        status = "interrupt"
        err = f"stopped at {state['intr']['kind']} ({state['intr']['pc']}) — set stub_brk/stub_svc or inspect handler"
    # A requested stop that was never reached, with no fault/intr, means a cap was hit.
    if status == "ok" and has_stop and (end_pc & ~1) != (stop & ~1):
        status = "incomplete"
        err = ("hit the instruction/time cap before reaching 'stop' — raise count/timeout_ms, "
               "widen the slice, or check the control flow (result is NOT complete)")

    out: dict = {"ok": status == "ok", "status": status, "arch": arch, "end_pc": hex(end_pc)}
    if err:
        out["error"] = err
    if state["fault"]:
        out["fault"] = state["fault"]
    if state["intr"]:
        out["intr"] = state["intr"]
    if state.get("halt"):
        out["halt"] = state["halt"]
    if state["files"]["opened"] or state["files"]["unseeded"]:
        out["files"] = state["files"]
    if reloc_report is not None:
        out["relocs_applied"] = reloc_report
    if state["svc"]:
        out["svc_intercepted"] = state["svc"]
    if state["svc_counts"]:
        out["svc_counts"] = state["svc_counts"]
    if state["mmap_ops"]:
        out["mmap_ops"] = state["mmap_ops"][:200]
        if len(state["mmap_ops"]) > 200:
            out["mmap_ops_truncated"] = True
    if state["stub_calls"]:
        out["stub_calls"] = state["stub_calls"]
    if state["import_calls"]:
        out["import_calls"] = state["import_calls"]

    if jni_state is not None:
        out["fake_jni"] = {"vm_ptr": hex(jni_state["vm_ptr"]), "env_ptr": hex(jni_state["env_ptr"])}
        out["jni_calls"] = jni_state["calls"]
        out["register_natives"] = jni_state["register_natives"]
        if jni_state["unmodeled_slots"]:
            out["unmodeled_jni_slots_hit"] = jni_state["unmodeled_slots"]

    # Returns the harness SUPPLIED rather than the target computed (stub/import/JNI/forced).
    # A clean status "ok" does NOT mean the run was faithful: unmapped reads fault and announce
    # themselves, but these returns default silently (0 unless overridden). If read_regs / the
    # result ride on any of them, model the real value and re-run, or mark [U] — never report a
    # stub default (e.g. 0) as the function's computed output.
    supplied = {
        "svc": (sum(state["svc_counts"].values()) if state.get("svc_counts") else len(state.get("svc") or [])),
        "imports": len(state.get("import_calls") or []),
        "forced_calls": len(state.get("stub_calls") or []),
        "jni": len(jni_state["calls"]) if jni_state is not None else 0,
    }
    supplied["total"] = sum(supplied.values())
    if supplied["total"]:
        supplied["note"] = ("these returns were SUPPLIED by the harness, not computed by the target; "
                            "status 'ok' is not proof of faithfulness. If the result depends on any, "
                            "model the real return and re-run, or mark [U] — don't report a stub default.")
        out["stubbed_returns"] = supplied

    reg_out = {}
    for name in spec.get("read_regs", []):
        key = name.lower()
        if key not in regs:
            raise ValueError(f"unknown register {name!r} for {arch}")
        v = uc.reg_read(regs[key])
        if arch == "arm64" and key.startswith("w"):
            v &= 0xFFFFFFFF
        reg_out[name] = hex(v)
    if reg_out:
        out["regs"] = reg_out

    mem_out = []
    for m in spec.get("read_mem", []):
        try:
            raw = bytes(uc.mem_read(_i(m["addr"]), _i(m["size"])))
            mem_out.append({"addr": hex(_i(m["addr"])), "hex": raw.hex(), "ascii_lossy": _ascii_lossy(raw)})
        except U.UcError as e:
            mem_out.append({"addr": hex(_i(m["addr"])), "error": str(e)})
    if mem_out:
        out["mem"] = mem_out

    if want_trace:
        out["trace_len"] = len(state["trace"])
        out["trace_truncated"] = len(state["trace"]) > MAX_TRACE_OUT
        out["trace_cap_hit"] = state["trace_cap_hit"]
        out["trace"] = state["trace"][:MAX_TRACE_OUT]
    return out


# ---------------------------------------------------------------------------
# Self-tests — dependency-free ELF/reloc tests always run; Unicorn tests gated.
# ---------------------------------------------------------------------------
def _build_elf64(dyn_entries: list[tuple[int, int]], extra: dict | None = None) -> bytes:
    """Minimal ELF64 with 1 PT_LOAD covering [0, 0x1000) and 1 PT_DYNAMIC at 0x200."""
    blob = bytearray(0x1000)
    blob[0:4] = b"\x7fELF"
    blob[4] = 2
    blob[5] = 1
    struct.pack_into("<Q", blob, 32, 64)        # e_phoff
    struct.pack_into("<HH", blob, 54, 56, 2)    # e_phentsize, e_phnum
    struct.pack_into("<IIQQQQQQ", blob, 64, 1, 5, 0, 0, 0, 0x1000, 0x1000, 0x1000)  # PT_LOAD
    struct.pack_into("<IIQQQQQQ", blob, 120, 2, 6, 0x200, 0x200, 0, 0x100, 0x100, 8)  # PT_DYNAMIC
    pos = 0x200
    for tag, val in dyn_entries + [(0, 0)]:
        struct.pack_into("<Qq", blob, pos, tag, val)
        pos += 16
    for off, raw in (extra or {}).items():
        blob[off:off + len(raw)] = raw
    return bytes(blob)


def _selftest_elf() -> None:
    import os
    import tempfile

    def with_elf(blob, fn):
        fd, path = tempfile.mkstemp(suffix=".so")
        try:
            os.write(fd, blob)
            os.close(fd)
            return fn(path)
        finally:
            os.unlink(path)

    # 1) RELA: one RELATIVE (applied) + one ABS64-import symbol (→ symreloc) + skip unknown.
    rela = struct.pack("<QQq", 0x800, R_AARCH64_RELATIVE, 0x44)
    rela += struct.pack("<QQq", 0x808, (1 << 32) | R_AARCH64_JUMP_SLOT, 0)   # sym #1, imported
    rela += struct.pack("<QQq", 0x810, (2 << 32) | 0x999, 0)                 # unknown type
    symtab = b"\x00" * 24  # sym0 (null)
    symtab += struct.pack("<IBBHQQ", 1, 0, 0, 0, 0, 0)  # sym1: name@1, shndx=0 (import)
    strtab = b"\x00open\x00"
    blob = _build_elf64(
        [(DT_RELA, 0x300), (DT_RELASZ, len(rela)), (DT_RELAENT, 24),
         (DT_SYMTAB, 0x400), (DT_STRTAB, 0x480), (DT_SYMENT, 24)],
        {0x300: rela, 0x400: symtab, 0x480: strtab})

    def check(path):
        img = ElfImage(path)
        patches, symrelocs, skipped = img.relocations(0x100000)
        assert patches == [(0x100800, 8, 0x100044)], patches
        assert len(symrelocs) == 1 and symrelocs[0][2] == "open" and symrelocs[0][3] is None, symrelocs
        assert skipped == {"0x999": 1}, skipped
        # back-compat shim folds symrelocs into counts
        p2, s2 = parse_elf_relative_relocs(path, "arm64", 0x100000)
        assert p2 == patches and s2.get("symbol_import") == 1, (p2, s2)
    with_elf(blob, check)

    # 2) RELR: compact relative. Address word 0x900, then a bitmap covering 0x908 & 0x918.
    for off in (0x900, 0x908, 0x918):
        pass
    relr = struct.pack("<Q", 0x900)                  # address entry → patch 0x900
    relr += struct.pack("<Q", (0b101 << 1) | 1)      # bitmap: bits 0,2 → 0x908, 0x918
    data_vals = {0x900: struct.pack("<Q", 0x10), 0x908: struct.pack("<Q", 0x20), 0x918: struct.pack("<Q", 0x30)}
    blob = _build_elf64([(DT_RELR, 0x300), (DT_RELRSZ, len(relr)), (DT_RELRENT, 8)],
                        {0x300: relr, **data_vals})

    def check_relr(path):
        patches, _s, _k = ElfImage(path).relocations(0x100000)
        got = {a: v for a, _w, v in patches}
        assert got == {0x100900: 0x100010, 0x100908: 0x100020, 0x100918: 0x100030}, got
    with_elf(blob, check_relr)

    # 3) Android-packed APS2 (RELA): 2 RELATIVE relocs grouped by a constant offset delta,
    #    carrying accumulating explicit addends (GROUPED_BY_OFFSET_DELTA | GROUP_HAS_ADDEND).
    body = b"APS2"
    body += _enc_sleb(2)                   # reloc_count = 2
    body += _enc_sleb(0x800)               # start offset
    body += _enc_sleb(2)                   # group_size
    body += _enc_sleb(1 | 8)               # flags
    body += _enc_sleb(8)                   # offset delta
    body += _enc_sleb(R_AARCH64_RELATIVE)  # info for reloc 0
    body += _enc_sleb(0x11)                # addend delta -> 0x11
    body += _enc_sleb(R_AARCH64_RELATIVE)  # info for reloc 1
    body += _enc_sleb(0x22)                # addend delta -> 0x33
    blob = _build_elf64([(DT_ANDROID_RELA, 0x300), (DT_ANDROID_RELASZ, len(body))],
                        {0x300: body})

    def check_aps2(path):
        patches, _s, k = ElfImage(path).relocations(0x100000)
        got = {a: v for a, _w, v in patches}
        # RELA (explicit accumulating addend): value = bias + addend
        assert got == {0x100808: 0x100011, 0x100810: 0x100033}, (got, k)
    with_elf(blob, check_aps2)


def _enc_sleb(value: int) -> bytes:
    out = bytearray()
    more = True
    while more:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not (byte & 0x40)) or (value == -1 and (byte & 0x40)):
            more = False
        else:
            byte |= 0x80
        out.append(byte)
    return bytes(out)


def _selftest() -> int:
    _selftest_elf()
    try:
        import unicorn  # noqa: F401
    except ImportError:
        print("OK (ELF/reloc parser verified: RELA, RELR, APS2, symbol relocs); "
              "SKIP Unicorn runtime tests —", INSTALL_HINT.splitlines()[0])
        return 0

    # 1) arm64 seed regs + run + w0 write mask: mov x0,#42 ; add x0,x0,#1 -> 43
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "400580d200040091"},
             "start": "0x10000", "count": 2, "read_regs": ["x0", "w0"]})
    assert r["ok"] and r["regs"]["x0"] == "0x2b" and r["regs"]["w0"] == "0x2b", r

    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "1f2003d5"},  # nop
             "regs": {"w0": "0x100000005"}, "start": "0x10000", "count": 1, "read_regs": ["x0"]})
    assert r["ok"] and r["regs"]["x0"] == "0x5", r

    # 2) arm64 seeded memory + ascii_lossy preview
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "2000403900040011"},
             "maps": [{"addr": "0x20000", "size": "0x1000", "perms": "rw"}],
             "mem": [{"addr": "0x20000", "bytes_hex": "414200"}],
             "regs": {"x1": "0x20000"}, "start": "0x10000", "count": 2,
             "read_regs": ["x0"], "read_mem": [{"addr": "0x20000", "size": 3}]})
    assert r["ok"] and r["regs"]["x0"] == "0x42" and r["mem"][0]["ascii_lossy"] == "AB.", r

    # 3) arm64 per-syscall svc_stubs (w8=56 -> 0x3); classification is by interrupt number
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "08078052010000d4"},  # mov w8,#56 ; svc #0
             "start": "0x10000", "count": 2, "svc_stubs": {"56": "0x3"}, "read_regs": ["x0"]})
    assert r["ok"] and r["regs"]["x0"] == "0x3" and r["svc_counts"]["56"] == 1, r

    # 4) arm64 brk stops cleanly unless stub_brk=True; with stub_brk it advances past the trap
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "000020d4"},  # brk #0
             "start": "0x10000", "count": 1, "stub_svc": True})
    assert not r["ok"] and r["status"] == "interrupt" and r["intr"]["kind"] == "brk", r
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "000020d41f2003d5"},  # brk ; nop
             "start": "0x10000", "stop": "0x10008", "count": 10, "stub_brk": True})
    assert r["ok"] and r["end_pc"] == "0x10008", r   # advanced past brk, reached stop

    # 5) arm64 explicit reloc (relative)
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "1f2003d5"},
             "relocs": [{"offset": "0x500", "type": "relative", "base": "0x20000", "addend": "0x123"}],
             "start": "0x10000", "count": 1, "read_mem": [{"addr": "0x20500", "size": 8}]})
    assert r["ok"] and int.from_bytes(bytes.fromhex(r["mem"][0]["hex"]), "little") == 0x20123, r

    # 6) arm64 unmapped access reported cleanly
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "400040f9"},
             "regs": {"x2": "0xdead0000"}, "start": "0x10000", "count": 1})
    assert not r["ok"] and r["status"] == "unmapped-access" and r["fault"], r

    # 7) incomplete: an infinite self-branch with a 'stop' that is never reached
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "00000014"},  # b .
             "start": "0x10000", "stop": "0x10004", "count": 50})
    assert not r["ok"] and r["status"] == "incomplete", r

    # 8) arm64 fake_jni: FindClass("com/ex/A") -> RegisterNatives([{"myStr","(I)Z",0x10400}], 1)
    methods = struct.pack("<QQQ", 0x30100, 0x30200, 0x10400)
    code_hex = (
        "f30300aa"  # mov x19, x0 (env)
        "680240f9"  # ldr x8, [x19]
        "081940f9"  # ldr x8, [x8, #0x30]  (FindClass)
        "00013fd6"  # blr x8
        "e10300aa"  # mov x1, x0
        "e20314aa"  # mov x2, x20 (methods ptr)
        "23008052"  # mov w3, #1
        "680240f9"  # ldr x8, [x19]
        "085d43f9"  # ldr x8, [x8, #0x6b8] (RegisterNatives)
        "00013fd6"  # blr x8
    )
    r = run({
        "arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": code_hex},
        "fake_jni": True, "inject_jni": True, "jni_entry": "env",
        "mem": [
            {"addr": "0x30000", "bytes_hex": b"com/ex/A\x00".hex()},
            {"addr": "0x30100", "bytes_hex": b"myStr\x00".hex()},
            {"addr": "0x30200", "bytes_hex": b"(I)Z\x00".hex()},
            {"addr": "0x30300", "bytes_hex": methods.hex()},
        ],
        "regs": {"x1": "0x30000", "x20": "0x30300"},
        "start": "0x10000", "stop": "0x10028",
    })
    assert r["ok"] and len(r["register_natives"]) == 1, r
    rn = r["register_natives"][0]
    assert rn["class"] == "com/ex/A" and rn["name"] == "myStr" and rn["signature"] == "(I)Z" and rn["fn_ptr"] == "0x10400", rn
    # a fake_jni run must flag that it leaned on harness-supplied returns (not a faithful compute)
    assert r["stubbed_returns"]["jni"] >= 1 and r["stubbed_returns"]["total"] >= 1, r.get("stubbed_returns")

    # 9) jni_stub_rets override wins even for a modelled slot (FindClass -> 0x77)
    find_hex = "f30300aa680240f9081940f900013fd6"  # mov x19,x0; ldr x8,[x19]; ldr x8,[x8,#0x30]; blr x8
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": find_hex},
             "fake_jni": True, "inject_jni": True, "jni_entry": "env",
             "mem": [{"addr": "0x30000", "bytes_hex": b"x\x00".hex()}],
             "regs": {"x1": "0x30000"}, "start": "0x10000", "stop": "0x10010",
             "jni_stub_rets": {"FindClass": "0x77"}, "read_regs": ["x0"]})
    assert r["ok"] and r["regs"]["x0"] == "0x77", r

    # 10) stub_calls logs the args it saw. mov w0,#1 ; bl 0x10010 (stubbed) ; nop. The stub
    #     forces x0=0x9 and returns to LR (0x10008), then the nop runs and we reach stop.
    r = run({"arch": "arm64",
             "code": {"addr": "0x10000", "bytes_hex": "20008052" "03000094" "1f2003d5"},
             "start": "0x10000", "stop": "0x1000c", "count": 10,
             "stub_calls": [{"addr": "0x10010", "ret": "0x9"}], "read_regs": ["x0"]})
    assert r["ok"] and r["regs"]["x0"] == "0x9" and r["stub_calls"][0]["args"][0] == "0x1", r

    # 11) arm32 svc reading r7
    r = run({"arch": "arm32", "code": {"addr": "0x10000", "bytes_hex": "3870a0e3000000ef"},  # mov r7,#56 ; svc #0
             "start": "0x10000", "count": 2, "svc_stubs": {"56": "0x9"}, "read_regs": ["r0"]})
    assert r["ok"] and r["regs"]["r0"] == "0x9", r

    # 12) thumb even start address (movs r0, #7)
    r = run({"arch": "thumb", "code": {"addr": "0x10000", "bytes_hex": "0720"},
             "start": "0x10000", "count": 1, "read_regs": ["r0"]})
    assert r["ok"] and r["regs"]["r0"] == "0x7", r

    # 13) lean VFS: openat('/x') then read(fd, buf, 4) serves the seeded bytes into buf.
    #     mov w8,#56; svc ; mov x1,x21(buf) ; mov x2,#4 ; mov w8,#63 ; svc
    vfs_hex = "08078052" "010000d4" "e10315aa" "820080d2" "e8078052" "010000d4"
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": vfs_hex},
             "maps": [{"addr": "0x30000", "size": "0x1000", "perms": "rw"},
                      {"addr": "0x31000", "size": "0x1000", "perms": "rw"}],
             "mem": [{"addr": "0x30000", "bytes_hex": b"/x\x00".hex()}],
             "regs": {"x1": "0x30000", "x21": "0x31000"},
             "files": {"/x": {"bytes_hex": "41424344"}},
             "start": "0x10000", "stop": "0x10018", "count": 10,
             "read_regs": ["x0"], "read_mem": [{"addr": "0x31000", "size": 4}]})
    assert r["ok"] and r["regs"]["x0"] == "0x4", r
    assert r["mem"][0]["hex"] == "41424344", r
    assert r["files"]["opened"][0]["path"] == "/x" and r["files"]["opened"][0]["len"] == 4, r

    # 13b) an unseeded path returns -ENOENT and is recorded, never derailing the run.
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "08078052010000d4"},
             "maps": [{"addr": "0x30000", "size": "0x1000", "perms": "rw"}],
             "mem": [{"addr": "0x30000", "bytes_hex": b"/proc/self/maps\x00".hex()}],
             "regs": {"x1": "0x30000"}, "start": "0x10000", "count": 2, "read_regs": ["x0"]})
    assert r["ok"] and r["regs"]["x0"] == hex((-ENOENT) & ((1 << 64) - 1)), r
    assert r["files"]["unseeded"][0]["path"] == "/proc/self/maps", r

    # 14) a self-terminate (kill syscall, w8=129) stops cleanly as status "halted".
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "28108052010000d4"},
             "start": "0x10000", "count": 2})
    assert not r["ok"] and r["status"] == "halted" and r["halt"]["kind"] == "kill", r

    print("selftest OK")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description="Unicorn emulation harness for ARM (arm64/arm32/thumb).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="run a JSON spec from --spec FILE or stdin")
    p.add_argument("--spec", help="path to the JSON spec (default: read stdin)")
    sub.add_parser("selftest", help="run built-in emulation & ELF relocation assertions")

    args = ap.parse_args()
    if args.cmd == "selftest":
        sys.exit(_selftest())
    if getattr(args, "spec", None):
        with open(args.spec, encoding="utf-8") as f:
            raw = f.read()
    else:
        raw = sys.stdin.read()
    try:
        out = run(json.loads(raw))
    except (ValueError, KeyError) as e:
        print(json.dumps({"ok": False, "status": "bad-spec", "error": f"bad spec: {e}"}, indent=2))
        sys.exit(2)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    sys.exit(0 if out.get("ok") else 1)


if __name__ == "__main__":
    _reexec_into_tools_venv_if_needed()
    main()
