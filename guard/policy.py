#!/usr/bin/env python3
"""Read hitl-policy.yaml and the user's optional hitl-policy.local.yaml.

Standard library only: the guard runs under plain python3, where PyYAML is often missing.
Only the scalars that drive behaviour are read (mode, limits, and each decision's
handling / default / locked). Prose fields are ignored. Anything unreadable raises
PolicyError, and callers must then treat every decision as "ask".

  policy.py effective [--root DIR]                  merged policy as JSON
  policy.py migrate --old FILE --base FILE --root DIR
                                                    carry user edits into the local file
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SHIPPED, LOCAL = "hitl-policy.yaml", "hitl-policy.local.yaml"
MODES = ("cautious", "balanced", "autonomous")
FIELDS = ("handling", "default", "locked")
_KV = re.compile(r"^( *)([A-Za-z_][\w-]*):(?:\s+(.*?))?\s*$")


class PolicyError(ValueError):
    pass


def _scalar(raw):
    raw = re.sub(r"\s+#.*$", "", raw or "").strip()
    if len(raw) > 1 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    if raw in ("true", "false"):
        return raw == "true"
    return int(raw) if re.fullmatch(r"\d+", raw) else raw


def parse(text: str) -> dict:
    out = {"mode": None, "limits": {}, "decisions": {}}
    section = current = None
    for n, line in enumerate(text.splitlines(), 1):
        if "\t" in line[: len(line) - len(line.lstrip())]:
            raise PolicyError(f"line {n}: tab indentation")
        m = _KV.match(line)
        if not m or line.lstrip().startswith("#"):
            continue
        indent, key, val = len(m[1]), m[2], m[3]
        if indent == 0:
            section, current = key, None
            if key == "mode":
                out["mode"] = _scalar(val)
        elif indent == 2 and section == "limits":
            out["limits"][key] = _scalar(val)
        elif indent == 2 and section == "decisions":
            current = key
            out["decisions"][key] = {}
        elif indent == 4 and section == "decisions" and current and key in FIELDS:
            out["decisions"][current][key] = _scalar(val)
    return out


def _check(p: dict, where: str, partial: bool) -> None:
    if p["mode"] is not None and p["mode"] not in MODES:
        raise PolicyError(f"{where}: unknown mode {p['mode']!r}")
    for k, v in p["limits"].items():
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            raise PolicyError(f"{where}: limits.{k} must be a positive whole number")
    for name, d in p["decisions"].items():
        h = d.get("handling")
        if h not in ("ask", "auto") and not (partial and h is None):
            raise PolicyError(f"{where}: {name}.handling must be ask or auto")
    if not partial and (p["mode"] is None or not p["decisions"]):
        raise PolicyError(f"{where}: mode or decisions missing")


def load(root: Path) -> dict:
    """Shipped policy with local overrides applied. Local can never loosen a locked decision."""
    try:
        pol = parse((root / SHIPPED).read_text(encoding="utf-8"))
        _check(pol, SHIPPED, False)
        pol["ignored_overrides"] = []
        lp = root / LOCAL
        if lp.is_file():
            loc = parse(lp.read_text(encoding="utf-8"))
            _check(loc, LOCAL, True)
            pol["mode"] = loc["mode"] or pol["mode"]
            pol["limits"].update(loc["limits"])
            for name, d in loc["decisions"].items():
                base = pol["decisions"].get(name)
                if base is None:
                    pol["ignored_overrides"].append(f"{name}: not a known decision")
                    continue
                for f in ("handling", "default"):
                    if f in d and d[f] != base.get(f):
                        if base.get("locked"):
                            pol["ignored_overrides"].append(f"{name}.{f}: decision is locked")
                        else:
                            base[f] = d[f]
        return pol
    except OSError as e:
        raise PolicyError(str(e)) from e


def handling(pol: dict, name: str) -> str:
    """Effective ask/auto once mode is applied. Unknown decisions ask."""
    d = pol["decisions"].get(name)
    if d is None or d.get("locked") or pol["mode"] == "cautious":
        return "ask"
    return "auto" if pol["mode"] == "autonomous" else d["handling"]


def migrate(old: Path, base: Path, root: Path) -> list:
    """Write what the user changed (old vs the version it came from) to the local file."""
    o, b = parse(old.read_text(encoding="utf-8")), parse(base.read_text(encoding="utf-8"))
    lines, notes = [], []
    if o["mode"] and o["mode"] != b["mode"]:
        lines.append(f"mode: {o['mode']}")
        notes.append(f"mode={o['mode']}")
    lim = {k: v for k, v in o["limits"].items() if v != b["limits"].get(k)}
    if lim:
        lines += ["limits:"] + [f"  {k}: {v}" for k, v in lim.items()]
        notes += [f"limits.{k}={v}" for k, v in lim.items()]
    dec = []
    for name, d in o["decisions"].items():
        bd = b["decisions"].get(name)
        if bd is None or bd.get("locked"):
            continue
        ch = {f: d[f] for f in ("handling", "default") if f in d and d[f] != bd.get(f)}
        if ch:
            dec += [f"  {name}:"] + [f"    {f}: {v}" for f, v in ch.items()]
            notes += [f"{name}.{f}={v}" for f, v in ch.items()]
    if dec:
        lines += ["decisions:"] + dec
    if not lines:
        return []
    dest = root / LOCAL
    if dest.exists():
        raise PolicyError(f"{dest} already exists; merge these by hand: {', '.join(notes)}")
    dest.write_text("# Your overrides of hitl-policy.yaml. Locked decisions cannot be loosened here.\n"
                    + "\n".join(lines) + "\n", encoding="utf-8")
    return notes


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    here = Path(__file__).resolve().parent.parent
    e = sub.add_parser("effective")
    e.add_argument("--root", type=Path, default=here)
    m = sub.add_parser("migrate")
    m.add_argument("--old", type=Path, required=True)
    m.add_argument("--base", type=Path, required=True)
    m.add_argument("--root", type=Path, default=here)
    a = ap.parse_args()
    try:
        if a.cmd == "effective":
            p = load(a.root)
            p["effective"] = {k: handling(p, k) for k in p["decisions"]}
            print(json.dumps(p, indent=2))
        else:
            notes = migrate(a.old, a.base, a.root)
            print("\n".join(notes) if notes else "no user changes")
    except (PolicyError, OSError) as ex:
        print(f"[!] {ex}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
