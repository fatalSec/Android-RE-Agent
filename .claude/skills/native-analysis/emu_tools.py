#!/usr/bin/env python3
"""
Unicorn emulation harness for native-analysis (the DETERMINISTIC half of emulation —
anti-analysis.md "Emulation method").

The split, deliberately:
  * JUDGMENT (you + Ghidra, NOT this script): WHICH slice to run, its start/stop addresses,
    the initial register/memory state to seed, which calls/syscalls to stub and with what
    return, and WHAT THE RESULT MEANS. The script cannot know any of this.
  * DETERMINISTIC (this script): the Unicorn mechanics — map page-aligned memory, load the
    bytes, seed registers, set up a stack, install hooks (unmapped-access, svc/intr stub,
    call stub, trace), run with instruction/time caps, read back registers/memory.

You express the judgment as a JSON SPEC (built from Ghidra: byte range, load address,
entry register/memory state); the script runs it and returns register/memory results +
status. Spec + result is reproducible EVIDENCE for the report. This is prescribed tooling
on bytes you extracted from the engine, so it is OUTSIDE the locked `adhoc_script` decision
(AGENTS.md) — but Unicorn is an OPTIONAL dependency (`optional_tool_install`): if it is not
installed this prints the install hint and exits, it never silently degrades.

Honest limit: a slice that reads global/heap/TLS state you did not seed will emulate
UNFAITHFULLY. The harness stops at the first unmapped access and tells you the fault address
so you can seed it — it does not invent data. Always verify an emulated value against the
binary before reporting it (no_fabrication).

SPEC (JSON, from --spec FILE or stdin):
{
  "arch": "arm64",                               // arm64 | arm32 | thumb | x86 | x86_64
  "code": {"addr":"0x10000","bytes_hex":"..."},  // or {"addr":..,"file":"abs/path.bin"}
  "maps":  [{"addr":"0x20000","size":"0x4000","perms":"rw"}],   // extra regions (perms: r/w/x)
  "mem":   [{"addr":"0x20000","bytes_hex":"05"}], // or {"addr":..,"file":..}  seed bytes
  "regs":  {"x1":"0x20000"},                      // seed registers (hex/int)
  "stack": {"addr":"0x70000000","size":"0x10000"},// optional; SP set near the top
  "start": "0x10000", "stop": "0x1000c",          // stop optional (else count/timeout govern)
  "count": 100000, "timeout_ms": 3000,            // safety caps (always enforced)
  "stub_svc": true, "svc_ret": "0x0",             // intercept svc/intr, set return reg
  "stub_calls": [{"addr":"0x..","ret":"0x0"}],    // force-return at these callee entries
  "trace": false,                                 // record executed (addr,size), capped
  "read_regs": ["x0"],                            // outputs
  "read_mem":  [{"addr":"0x20000","size":64}]     // outputs (hex)
}
"""

from __future__ import annotations

import argparse
import json
import sys

INSTALL_HINT = ("Unicorn is not installed (optional dependency). Install it to emulate:\n"
                "  pip install unicorn       # or into the agent's venv\n"
                "This is the `optional_tool_install` decision — ask/skip per policy.")


def _i(v) -> int:
    """Accept an int or a '0x..'/decimal string."""
    return v if isinstance(v, int) else int(str(v), 0)


def _perms(s: str, U):
    p = 0
    if "r" in s: p |= U.UC_PROT_READ
    if "w" in s: p |= U.UC_PROT_WRITE
    if "x" in s: p |= U.UC_PROT_EXEC
    return p or U.UC_PROT_ALL


def _load_bytes(obj: dict) -> bytes:
    if "bytes_hex" in obj:
        return bytes.fromhex(obj["bytes_hex"].replace(" ", "").replace("\n", ""))
    if "file" in obj:
        with open(obj["file"], "rb") as f:
            return f.read()
    raise ValueError("code/mem entry needs 'bytes_hex' or 'file'")


PAGE = 0x1000


def _regmap(arch: str, uc_mod):
    a64 = __import__("unicorn.arm64_const", fromlist=["x"])
    a32 = __import__("unicorn.arm_const", fromlist=["x"])
    x86 = __import__("unicorn.x86_const", fromlist=["x"])
    m: dict[str, int] = {}
    if arch == "arm64":
        for n in range(31):
            m[f"x{n}"] = getattr(a64, f"UC_ARM64_REG_X{n}")
            m[f"w{n}"] = getattr(a64, f"UC_ARM64_REG_X{n}")  # masked on read
        m.update(sp=a64.UC_ARM64_REG_SP, pc=a64.UC_ARM64_REG_PC,
                 lr=a64.UC_ARM64_REG_X30, fp=a64.UC_ARM64_REG_X29)
    elif arch in ("arm32", "thumb"):
        for n in range(13):
            m[f"r{n}"] = getattr(a32, f"UC_ARM_REG_R{n}")
        m.update(sp=a32.UC_ARM_REG_SP, lr=a32.UC_ARM_REG_LR, pc=a32.UC_ARM_REG_PC)
    elif arch in ("x86", "x86_64"):
        names = (["eax", "ebx", "ecx", "edx", "esi", "edi", "esp", "ebp", "eip"] if arch == "x86"
                 else ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp", "rip",
                       "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"])
        for n in names:
            m[n] = getattr(x86, f"UC_X86_REG_{n.upper()}")
    return m


def _ret_reg(arch: str) -> str:
    return {"arm64": "x0", "arm32": "r0", "thumb": "r0", "x86": "eax", "x86_64": "rax"}[arch]


def run(spec: dict) -> dict:
    try:
        import unicorn as U
    except ImportError:
        return {"ok": False, "error": "unicorn-not-installed", "hint": INSTALL_HINT}

    arch = spec.get("arch", "arm64")
    arch_mode = {
        "arm64": (U.UC_ARCH_ARM64, U.UC_MODE_ARM),
        "arm32": (U.UC_ARCH_ARM, U.UC_MODE_ARM),
        "thumb": (U.UC_ARCH_ARM, U.UC_MODE_THUMB),
        "x86":   (U.UC_ARCH_X86, U.UC_MODE_32),
        "x86_64": (U.UC_ARCH_X86, U.UC_MODE_64),
    }
    if arch not in arch_mode:
        raise ValueError(f"unknown arch {arch!r}")
    uc = U.Uc(*arch_mode[arch])
    regs = _regmap(arch, U)

    mapped: list[tuple[int, int]] = []

    def ensure(addr: int, size: int, perms: str):
        start = addr & ~(PAGE - 1)
        end = (addr + size + PAGE - 1) & ~(PAGE - 1)
        pg = start
        while pg < end:
            if not any(lo <= pg < hi for lo, hi in mapped):
                uc.mem_map(pg, PAGE, _perms(perms, U))
                mapped.append((pg, pg + PAGE))
            pg += PAGE

    # 1) regions: explicit maps, then code (rwx), stack (rw), seed targets (rw)
    for mp in spec.get("maps", []):
        ensure(_i(mp["addr"]), _i(mp.get("size", PAGE)), mp.get("perms", "rwx"))
    code = spec["code"]
    code_bytes = _load_bytes(code)
    code_addr = _i(code["addr"])
    ensure(code_addr, len(code_bytes), "rwx")
    uc.mem_write(code_addr, code_bytes)

    st = spec.get("stack", {"addr": 0x7F000000, "size": 0x20000})
    st_addr, st_size = _i(st["addr"]), _i(st["size"])
    ensure(st_addr, st_size, "rw")
    sp = st_addr + st_size - 0x1000
    uc.reg_write(regs["sp"], sp)

    for seed in spec.get("mem", []):
        b = _load_bytes(seed)
        ensure(_i(seed["addr"]), len(b), "rw")
        uc.mem_write(_i(seed["addr"]), b)

    # 2) registers (after stack so an explicit sp wins)
    for name, val in spec.get("regs", {}).items():
        key = name.lower()
        if key not in regs:
            raise ValueError(f"unknown register {name!r} for {arch}")
        uc.reg_write(regs[key], _i(val))

    state: dict = {"fault": None, "trace": [], "svc": []}

    # 3) hooks
    def h_unmapped(uc_, access, address, size, value, _ud):
        state["fault"] = {"addr": hex(address), "size": size, "access": int(access),
                          "pc": hex(uc_.reg_read(regs["pc"] if "pc" in regs else regs.get("rip", regs.get("eip"))))}
        return False  # stop

    uc.hook_add(U.UC_HOOK_MEM_UNMAPPED, h_unmapped)

    if spec.get("stub_svc"):
        svc_ret = _i(spec.get("svc_ret", 0))
        rr = regs[_ret_reg(arch)]

        def h_intr(uc_, intno, _ud):
            state["svc"].append({"intno": int(intno), "ret": hex(svc_ret)})
            uc_.reg_write(rr, svc_ret)
        uc.hook_add(U.UC_HOOK_INTR, h_intr)

    stubs = {_i(s["addr"]): _i(s.get("ret", 0)) for s in spec.get("stub_calls", [])}
    want_trace = bool(spec.get("trace"))
    if stubs or want_trace:
        lr_key = regs.get("lr")

        def h_code(uc_, address, size, _ud):
            if want_trace and len(state["trace"]) < 20000:
                state["trace"].append({"addr": hex(address), "size": size})
            if address in stubs:
                uc_.reg_write(regs[_ret_reg(arch)], stubs[address])
                if lr_key is not None:
                    uc_.reg_write(regs["pc"], uc_.reg_read(lr_key))
        uc.hook_add(U.UC_HOOK_CODE, h_code)

    # 4) run with caps
    start = _i(spec.get("start", code_addr))
    stop = _i(spec["stop"]) if "stop" in spec else 0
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
    if state["fault"] and status == "ok":
        status = "unmapped-access"

    out: dict = {"ok": status == "ok", "status": status, "arch": arch, "end_pc": None}
    pc_key = regs.get("pc") or regs.get("rip") or regs.get("eip")
    if pc_key is not None:
        out["end_pc"] = hex(uc.reg_read(pc_key))
    if err:
        out["error"] = err
    if state["fault"]:
        out["fault"] = state["fault"]
    if state["svc"]:
        out["svc_intercepted"] = state["svc"]
    reg_out = {}
    for name in spec.get("read_regs", []):
        key = name.lower()
        if key not in regs:
            raise ValueError(f"unknown register {name!r} for {arch}")
        v = uc.reg_read(regs[key])
        reg_out[name] = hex(v & 0xFFFFFFFF if key.startswith(("w", "e")) else v)
    if reg_out:
        out["regs"] = reg_out
    mem_out = []
    for m in spec.get("read_mem", []):
        try:
            data = uc.mem_read(_i(m["addr"]), _i(m["size"]))
            mem_out.append({"addr": hex(_i(m["addr"])), "hex": bytes(data).hex()})
        except U.UcError as e:
            mem_out.append({"addr": hex(_i(m["addr"])), "error": str(e)})
    if mem_out:
        out["mem"] = mem_out
    if want_trace:
        out["trace_len"] = len(state["trace"])
        out["trace"] = state["trace"][:200]
    return out


def _selftest() -> int:
    try:
        import unicorn  # noqa: F401
    except ImportError:
        print("SKIP: unicorn not installed —", INSTALL_HINT.splitlines()[0])
        return 0

    # 1) seed regs + run + read: mov x0,#42 ; add x0,x0,#1  -> 43
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "400580d200040091"},
             "start": "0x10000", "count": 2, "read_regs": ["x0"]})
    assert r["ok"] and r["regs"]["x0"] == "0x2b", r

    # 2) emulate code that READS seeded memory: ldrb w0,[x1] ; add w0,w0,#1 ; x1->0x20000=[0x05] -> 6
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "20004039 00040011".replace(" ", "")},
             "maps": [{"addr": "0x20000", "size": "0x1000", "perms": "rw"}],
             "mem": [{"addr": "0x20000", "bytes_hex": "05"}],
             "regs": {"x1": "0x20000"}, "start": "0x10000", "count": 2,
             "read_regs": ["x0"], "read_mem": [{"addr": "0x20000", "size": 1}]})
    assert r["ok"] and r["regs"]["x0"] == "0x6" and r["mem"][0]["hex"] == "05", r

    # 3) svc stub: mov x0,#1 ; svc #0 ; add x0,x0,#1  with svc_ret=7 -> 8
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "200080d20100 00d400040091".replace(" ", "")},
             "start": "0x10000", "count": 3, "stub_svc": True, "svc_ret": "0x7",
             "read_regs": ["x0"]})
    assert r["ok"] and r["regs"]["x0"] == "0x8" and r["svc_intercepted"], r

    # 4) unmapped access is reported, not crashed: ldr x0,[x2] with x2 unmapped
    r = run({"arch": "arm64", "code": {"addr": "0x10000", "bytes_hex": "400040f9"},  # ldr x0,[x2]
             "regs": {"x2": "0xdead0000"}, "start": "0x10000", "count": 1,
             "read_regs": ["x0"]})
    assert not r["ok"] and r["status"] == "unmapped-access" and r["fault"], r

    print("selftest OK")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description="Unicorn emulation harness (spec in, results out).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="run a JSON spec from --spec FILE or stdin")
    p.add_argument("--spec", help="path to the JSON spec (default: read stdin)")
    sub.add_parser("selftest", help="run built-in emulation assertions")

    args = ap.parse_args()
    if args.cmd == "selftest":
        sys.exit(_selftest())
    raw = open(args.spec).read() if getattr(args, "spec", None) else sys.stdin.read()
    try:
        out = run(json.loads(raw))
    except (ValueError, KeyError) as e:
        print(json.dumps({"ok": False, "error": f"bad spec: {e}"}, indent=2))
        sys.exit(2)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    sys.exit(0 if out.get("ok") else 1)


if __name__ == "__main__":
    main()
