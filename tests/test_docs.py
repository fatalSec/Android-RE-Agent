#!/usr/bin/env python3
"""Offline doc & skill lint: links, TOC anchors, orphaned references, stale terms,
SKILL.md frontmatter, and byte/token budgets so bloat and drift don't creep back in."""
import re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MD_FILES = sorted(
    list((ROOT / ".claude/skills").rglob("*.md"))
    + list((ROOT / "docs").glob("*.md"))
    + list((ROOT / "templates").glob("*.md"))
    + [ROOT / "AGENTS.md", ROOT / "README.md"]
)

def slugify(heading: str) -> str:
    s = heading.strip().lower()
    s = re.sub(r"`", "", s)
    s = re.sub(r"[^\w\s-]", "", s)
    s = re.sub(r"\s", "-", s)
    return s

bad = 0
def fail(msg: str) -> None:
    global bad
    bad += 1
    print(f"  FAIL {msg}")

# 1. SKILL.md frontmatter + budgets
SKILL_BUDGET = 12_000  # bytes (~3k tokens)
for p in sorted((ROOT / ".claude/skills").glob("*/SKILL.md")):
    txt = p.read_text()
    m = re.match(r"^---\n(.*?)\n---\n", txt, re.S)
    if not m:
        fail(f"{p.relative_to(ROOT)}: missing YAML frontmatter"); continue
    fm = {}
    for ln in m.group(1).splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            fm[k.strip()] = v.strip()
    if fm.get("name") != p.parent.name:
        fail(f"{p.relative_to(ROOT)}: frontmatter name '{fm.get('name')}' != dir '{p.parent.name}'")
    desc = fm.get("description", "")
    if not desc or len(desc) > 1024:
        fail(f"{p.relative_to(ROOT)}: description length {len(desc)} out of bounds (1..1024)")
    if len(txt.encode("utf-8")) > SKILL_BUDGET:
        fail(f"{p.relative_to(ROOT)}: {len(txt.encode('utf-8'))} bytes exceeds {SKILL_BUDGET}")

for rel, cap in [("AGENTS.md", 16_000), ("hitl-policy.yaml", 10_000)]:
    sz = (ROOT / rel).stat().st_size
    if sz > cap:
        fail(f"{rel}: {sz} bytes exceeds {cap}")

# 2. Relative links + same-file #anchor links
for p in MD_FILES:
    txt = p.read_text()
    # Skip fenced code blocks for link checking
    no_code = re.sub(r"```.*?```", "", txt, flags=re.S)
    anchors = {slugify(h) for h in re.findall(r"^#{1,6}\s+(.*)$", no_code, flags=re.M)}
    for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", no_code):
        tgt = m.group(1).strip()
        if tgt.startswith(("http://", "https://", "mailto:")):
            continue
        if tgt.startswith("#"):
            slug = tgt[1:]
            if slug not in anchors:
                fail(f"{p.relative_to(ROOT)}: broken anchor '#{slug}'")
            continue
        file_part = tgt.split("#", 1)[0]
        if not file_part:
            continue
        resolved = (p.parent / file_part).resolve()
        if not resolved.exists():
            fail(f"{p.relative_to(ROOT)}: broken link '{tgt}'")

# 3. Orphaned references/*.md (must be referenced outside itself)
ref_files = sorted((ROOT / ".claude/skills").glob("*/references/*.md"))
corpus = {p: p.read_text() for p in MD_FILES}
for ref in ref_files:
    hits = sum(1 for q, t in corpus.items() if q != ref and ref.name in t)
    if hits == 0:
        fail(f"{ref.relative_to(ROOT)}: orphaned reference (not mentioned outside itself)")

# 4. Banned stale / target-specific terms (skip docs/DESIGN.md which explains history)
BANNED = [
    r"\bemu_tools\.py\b",
    r"\bfake_jni\b",
    r"\bgooMBA\b",
    r"\bKiKy[Pp][Ss]\b",
    r"\bGarudaDefender\b",
    r"\bemu-E3\b",
]
lint_targets = [p for p in MD_FILES if p.name != "DESIGN.md"] + [ROOT / "hitl-policy.yaml"]
for p in lint_targets:
    txt = p.read_text()
    for pat in BANNED:
        if re.search(pat, txt):
            fail(f"{p.relative_to(ROOT)}: banned stale term matching /{pat}/")

print(f"doc lint {'OK' if bad == 0 else 'FAILED'}: {len(MD_FILES)} markdown files, "
      f"{len(ref_files)} references, {bad} bad")
sys.exit(1 if bad else 0)
