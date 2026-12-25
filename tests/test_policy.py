#!/usr/bin/env python3
"""hitl-policy.yaml is well-formed, every decision a skill references exists, and the
safety-critical decisions are still marked locked. Self-contained (no PyYAML, no helpers):
the agent reads the policy file directly, so this is just a dev/CI guard against a typo or a
dangling `→ Decision point:` reference."""
import re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
text = (ROOT / "hitl-policy.yaml").read_text()

# decision ids: 2-space-indented `name:` under the top-level `decisions:` block
lines = text.splitlines()
in_dec = False
ids, locked = {}, set()
cur = None
for ln in lines:
    if re.match(r"^decisions:\s*$", ln):
        in_dec = True; continue
    if in_dec and re.match(r"^\S", ln):      # a new top-level key ends the block
        in_dec = False
    if not in_dec:
        continue
    m = re.match(r"^  ([a-z_]+):\s*$", ln)
    if m:
        cur = m.group(1); ids[cur] = True; continue
    if cur and re.match(r"^    locked:\s*true\b", ln):
        locked.add(cur)

bad = 0
if len(ids) < 10:
    bad += 1; print(f"  FAIL only {len(ids)} decisions parsed — policy file shape changed?")

referenced = set()
for f in list((ROOT / ".claude/skills").rglob("*.md")) + [ROOT / "AGENTS.md"]:
    for m in re.finditer(r"Decision point:\s*`?([a-z_]+)`?", f.read_text()):
        referenced.add(m.group(1))
for r in sorted(referenced):
    if r not in ids:
        bad += 1; print(f"  FAIL decision point '{r}' referenced in a skill but not in hitl-policy.yaml")

MUST_LOCK = {"adhoc_script", "modify_target", "signing_identity", "authorization_unclear",
             "dynamic_execution", "network_egress", "destructive_fs", "no_fabrication"}
for k in sorted(MUST_LOCK):
    if k not in ids:
        bad += 1; print(f"  FAIL expected decision '{k}' missing")
    elif k not in locked:
        bad += 1; print(f"  FAIL decision '{k}' must be locked: true")
for need in ("prior_workspace_exists", "steering_checkpoint", "findings_checkpoint", "user_finding"):
    if need not in ids:
        bad += 1; print(f"  FAIL expected decision '{need}' missing")

print(f"policy test {'OK' if bad == 0 else 'FAILED'}: {len(ids)} decisions, "
      f"{len(locked)} locked, {len(referenced)} referenced, {bad} bad")
sys.exit(1 if bad else 0)
