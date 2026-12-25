#!/usr/bin/env python3
"""
JNI name/signature helper for native-analysis (the DETERMINISTIC half of jni-mapping).

Scope — pure string/number transforms on data the ENGINES already produced:
  * demangle : a `Java_...` export symbol  -> Java class + method (+ arg types)
  * mangle   : a Java FQN (+ optional signature) -> the expected `Java_...` symbol
  * sig      : a JNI type descriptor `(II)Ljava/lang/String;` -> readable types
  * envslot  : JNIEnv function-table slot <-> byte offset (spot RegisterNatives etc.)

It never reads the .so/APK, never parses the binary, never reconstructs the
JNINativeMethod[] array from bytes — the engines (ghidra-mcp / jadx-headless) do all of
that. This is lookup/arithmetic only, so it sits OUTSIDE the locked `adhoc_script`
decision (same class as apk-repack/apk_tools.py). Always cross-check its output against
ground truth: a demangled FQN is real only if jadx has that class; a predicted symbol is
real only if it is an actual export in Ghidra.
"""

from __future__ import annotations

import argparse
import json
import sys

# ---------------------------------------------------------------------------
# JNI name mangling (JNI spec §Resolving Native Method Names)
#   /  -> _        _ -> _1        ;  -> _2        [ -> _3
#   any other non-[A-Za-z0-9] char -> _0XXXX  (lowercase 4-hex Unicode code point)
# The method-name / signature boundary (for overloaded natives) is "__".
# ---------------------------------------------------------------------------

PRIMS = {"V": "void", "Z": "boolean", "B": "byte", "C": "char",
         "S": "short", "I": "int", "J": "long", "F": "float", "D": "double"}


def mangle_str(s: str) -> str:
    """Mangle one chunk. `/` is the package/descriptor separator in the input."""
    out = []
    for ch in s:
        if ch.isascii() and ch.isalnum():
            out.append(ch)
        elif ch == "/":
            out.append("_")
        elif ch == "_":
            out.append("_1")
        elif ch == ";":
            out.append("_2")
        elif ch == "[":
            out.append("_3")
        else:
            out.append("_0%04x" % ord(ch))
    return "".join(out)


def mangle(fqcn: str, method: str, descriptor: str | None = None) -> str:
    """Java FQN + method (+ optional JNI method descriptor) -> Java_ export symbol."""
    body = mangle_str(fqcn.replace(".", "/")) + "_" + mangle_str(method)
    if descriptor:
        if "(" not in descriptor or ")" not in descriptor:
            raise ValueError(f"not a method descriptor: {descriptor!r}")
        args = descriptor[descriptor.index("(") + 1: descriptor.index(")")]
        parse_field_descriptors(args)  # validate
        body += "__" + mangle_str(args)
    return "Java_" + body


def _unescape(s: str) -> str:
    """Reverse the escapes and turn bare `_` back into the `/` separator."""
    out, i, n = [], 0, len(s)
    while i < n:
        c = s[i]
        if c == "_":
            if i + 1 >= n:
                out.append("/")
                i += 1
                continue
            nx = s[i + 1]
            if nx == "1":
                out.append("_"); i += 2
            elif nx == "2":
                out.append(";"); i += 2
            elif nx == "3":
                out.append("["); i += 2
            elif nx == "0":
                out.append(chr(int(s[i + 2:i + 6], 16))); i += 6
            else:
                out.append("/"); i += 1   # bare underscore = separator
        else:
            out.append(c)
            i += 1
    return "".join(out)


def demangle(symbol: str) -> dict:
    """Java_ export symbol -> {class, method, arg_types?, ambiguous?, candidates?}.

    The method/signature split "__" is located by validating the tail as a JNI arg list,
    which makes the common cases deterministic. If multiple "__" boundaries parse cleanly
    as JNI arg lists (possible when names contain underscores against the boundary), all
    candidates are returned and `ambiguous: true` is set so the caller cross-checks jadx.
    """
    if not symbol.startswith("Java_"):
        raise ValueError("not a static-JNI export (no 'Java_' prefix) — likely RegisterNatives or JNA")
    body = symbol[len("Java_"):]

    splits: list[tuple[str, list[str]]] = []
    p = body.find("__")
    while p != -1:
        tail = body[p + 2:]
        try:
            args = parse_field_descriptors(_unescape(tail))
            splits.append((body[:p], args))
        except ValueError:
            pass
        p = body.find("__", p + 1)

    if splits:
        name_part, arg_types = splits[0]
    else:
        name_part, arg_types = body, None

    path = _unescape(name_part)          # e.g. com/example/Foo/method
    if "/" not in path:
        raise ValueError(f"cannot split class/method in {symbol!r}")
    cls, method = path.rsplit("/", 1)
    res: dict = {"symbol": symbol, "class": cls.replace("/", "."), "method": method}
    if arg_types is not None:
        res["arg_types"] = arg_types
        if len(splits) > 1:
            res["ambiguous"] = True
            cands = []
            for np_, at_ in splits:
                pth = _unescape(np_)
                if "/" in pth:
                    cc, mm = pth.rsplit("/", 1)
                    cands.append({"class": cc.replace("/", "."), "method": mm, "arg_types": at_})
            res["candidates"] = cands
            res["note"] = ("multiple '__' boundaries parse as valid JNI arg lists — confirm the real "
                           "class/method/args against the jadx `native` declaration")
        else:
            res["note"] = ("arg types from the overload long-name; the return type is not encoded in a JNI "
                           "symbol — confirm the full signature against the jadx `native` declaration")
    else:
        res["note"] = ("short-form symbol: no signature encoded — read arg/return types from the jadx "
                       "`native` declaration, and confirm this class exists there")
    return res


# ---------------------------------------------------------------------------
# JNI type descriptors
# ---------------------------------------------------------------------------

def _read_one(s: str, i: int) -> tuple[str, int]:
    arr = 0
    while i < len(s) and s[i] == "[":
        arr += 1
        i += 1
    if i >= len(s):
        raise ValueError(f"truncated descriptor: {s!r}")
    c = s[i]
    if c == "L":
        end = s.find(";", i)
        if end == -1:
            raise ValueError(f"unterminated object type in {s!r}")
        base = s[i + 1:end].replace("/", ".")
        i = end + 1
    elif c in PRIMS:
        base = PRIMS[c]
        i += 1
    else:
        raise ValueError(f"bad type char {c!r} in {s!r}")
    return base + "[]" * arr, i


def parse_field_descriptors(s: str) -> list[str]:
    """Parse a concatenation of field descriptors (no parens). 'V' is rejected here."""
    out, i = [], 0
    while i < len(s):
        t, i = _read_one(s, i)
        if t == "void":
            raise ValueError("'V' (void) is not a valid field/argument type")
        out.append(t)
    return out


def parse_method_descriptor(d: str) -> dict:
    if not (d.startswith("(") and ")" in d):
        raise ValueError(f"not a method descriptor: {d!r}")
    args_s, ret_s = d[1:d.index(")")], d[d.index(")") + 1:]
    ret, j = _read_one(ret_s, 0)
    if j != len(ret_s):
        raise ValueError(f"trailing chars in return type of {d!r}")
    return {"args": parse_field_descriptors(args_s), "return": ret}


# ---------------------------------------------------------------------------
# JNIEnv function table — the slots that matter for finding RegisterNatives.
# Index is the position in JNINativeInterface (jni.h order); offset = index * ptr_size.
# Only the canonical, well-known slots are shipped; derive any other as index*8 (arm64)
# / index*4 (arm32) from jni.h, or kb_search("JNIEnv function table offsets").
# ---------------------------------------------------------------------------

# Verified against JDK jni.h (struct JNINativeInterface_ / struct JNIInvokeInterface_).
ENV_SLOTS = {
    "DefineClass": 5,
    "FindClass": 6,
    "ExceptionClear": 17,
    "NewGlobalRef": 21,
    "GetObjectClass": 31,
    "GetMethodID": 33,
    "GetFieldID": 94,
    "GetStaticMethodID": 113,
    "GetStaticFieldID": 144,
    "NewStringUTF": 167,
    "GetStringUTFChars": 169,
    "RegisterNatives": 215,
    "UnregisterNatives": 216,
    "ExceptionCheck": 228,
}

VM_SLOTS = {
    "DestroyJavaVM": 3,
    "AttachCurrentThread": 4,
    "DetachCurrentThread": 5,
    "GetEnv": 6,
    "AttachCurrentThreadAsDaemon": 7,
}


def envslot(key: str | None) -> dict:
    rows = []
    for name, idx in sorted(ENV_SLOTS.items(), key=lambda kv: kv[1]):
        rows.append({"name": name, "index": idx,
                     "arm64_offset": "0x%x" % (idx * 8), "arm32_offset": "0x%x" % (idx * 4)})
    if key is None:
        return {"slots": rows,
                "note": "offset = index * pointer_size; others derive from jni.h order or kb_search"}
    k = key.lower()
    if k.startswith("0x") or k.isdigit():
        off = int(k, 0)
        for r in rows:
            if r["arm64_offset"] == hex(off) or r["arm32_offset"] == hex(off):
                return r
        return {"query": key, "match": None,
                "note": "no canonical slot at that offset; arm64 index=offset/8, arm32 index=offset/4"}
    for r in rows:
        if r["name"].lower() == k:
            return r
    return {"query": key, "match": None, "note": "not in the shipped canonical set"}


# ---------------------------------------------------------------------------

def _selftest() -> int:
    # mangle / demangle round-trips
    assert mangle("com.example.Foo", "nativeInit") == "Java_com_example_Foo_nativeInit"
    assert mangle("com.ex.A", "do_thing") == "Java_com_ex_A_do_1thing"
    assert mangle("a.b.C", "f", "(ILjava/lang/String;)V") == "Java_a_b_C_f__ILjava_lang_String_2"
    assert mangle("a.b.Outer$In", "g") == "Java_a_b_Outer_00024In_g"

    d = demangle("Java_com_example_Foo_nativeInit")
    assert d["class"] == "com.example.Foo" and d["method"] == "nativeInit", d
    d = demangle("Java_a_b_C_f__ILjava_lang_String_2")
    assert d["class"] == "a.b.C" and d["method"] == "f", d
    assert d["arg_types"] == ["int", "java.lang.String"], d
    d = demangle("Java_com_ex_A_do_1thing")
    assert d["class"] == "com.ex.A" and d["method"] == "do_thing", d
    d = demangle("Java_a_b_Outer_00024In_g")
    assert d["class"] == "a.b.Outer$In" and d["method"] == "g", d

    # signatures
    assert parse_method_descriptor("(I[BLjava/lang/String;)Z") == {
        "args": ["int", "byte[]", "java.lang.String"], "return": "boolean"}
    assert parse_field_descriptors("") == []
    for bad in ("Q", "Ljava/lang/String", "["):
        try:
            parse_field_descriptors(bad); raise AssertionError(f"expected failure: {bad}")
        except ValueError:
            pass

    # env slots (verified against JDK jni.h)
    assert envslot("RegisterNatives")["arm64_offset"] == "0x6b8"
    assert envslot("0x6b8")["name"] == "RegisterNatives"
    assert envslot("GetStringUTFChars")["arm64_offset"] == "0x548"
    assert envslot("FindClass")["arm32_offset"] == "0x18"
    assert not demangle("Java_a_b_C_f__ILjava_lang_String_2").get("ambiguous")
    assert demangle("Java_a_b_C_f__I")["arg_types"] == ["int"]
    # Multiple valid '__' boundaries flag ambiguous=True with candidates
    amb = demangle("Java_a_b_C_f__Ljava_x__Ly_2")
    assert amb.get("ambiguous") is True and len(amb.get("candidates", [])) == 2, amb
    print("selftest OK")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description="JNI name/signature helper (deterministic transforms only).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("demangle", help="Java_ export symbol -> class/method(/args)")
    p.add_argument("symbol")

    p = sub.add_parser("mangle", help="Java FQN (+ optional descriptor) -> expected Java_ symbol")
    p.add_argument("fqcn", help="fully-qualified class, e.g. com.example.Foo")
    p.add_argument("method", help="method name")
    p.add_argument("--sig", help="JNI method descriptor for overload disambiguation, e.g. '(I)V'")

    p = sub.add_parser("sig", help="JNI method descriptor -> readable types")
    p.add_argument("descriptor", help="e.g. '(ILjava/lang/String;)V'")

    p = sub.add_parser("envslot", help="JNIEnv slot <-> byte offset (RegisterNatives, FindClass, …)")
    p.add_argument("key", nargs="?", help="slot name or offset (e.g. RegisterNatives / 0x6b8); omit to list")

    sub.add_parser("selftest", help="run built-in assertions")

    args = ap.parse_args()
    try:
        if args.cmd == "selftest":
            sys.exit(_selftest())
        elif args.cmd == "demangle":
            out = demangle(args.symbol)
        elif args.cmd == "mangle":
            out = {"symbol": mangle(args.fqcn, args.method, args.sig)}
        elif args.cmd == "sig":
            out = parse_method_descriptor(args.descriptor)
        elif args.cmd == "envslot":
            out = envslot(args.key)
        print(json.dumps(out, indent=2, ensure_ascii=False))
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
