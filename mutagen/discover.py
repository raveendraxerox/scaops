"""Inventory of a harness: which guide files and sensor files exist in a repo.

This is facts only. Deciding which rules matter (intents) is the job of the
onboard-harness skill. Discovery cannot see server-side policy, managed settings
outside the repo, or bespoke scripts, and says so in its output.
"""
from __future__ import annotations

import fnmatch
import json
import os
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".mutagen-out", ".venv", "venv", "dist", "build"}

# (glob on the posix-style relative path, kind, what it is)
GUIDE_PATTERNS = [
    ("CLAUDE.md", "guide", "Claude Code project instructions"),
    ("**/CLAUDE.md", "guide", "Claude Code instructions"),
    ("**/managed-CLAUDE.md", "guide", "organization-wide Claude instructions"),
    ("AGENTS.md", "guide", "agent instructions"),
    ("**/AGENTS.md", "guide", "agent instructions"),
    ("**/GEMINI.md", "guide", "Gemini instructions"),
    ("**/.cursorrules", "guide", "Cursor rules"),
    (".cursor/rules/**", "guide", "Cursor rules"),
    (".github/copilot-instructions.md", "guide", "Copilot instructions"),
    ("**/SKILL.md", "guide", "skill (workflow instructions)"),
    ("**/.claude/commands/*.md", "guide", "slash command"),
    ("**/.claude/agents/*.md", "guide", "agent persona"),
    ("agents/*.md", "guide", "agent persona"),
]
SENSOR_PATTERNS = [
    ("**/managed-settings*.json", "sensor", "managed settings (permissions, hooks)"),
    ("**/.claude/settings*.json", "sensor", "Claude Code settings (permissions, hooks)"),
    ("**/hooks/hooks.json", "sensor", "hook registration"),
    ("**/hooks/*.sh", "sensor", "hook script"),
    ("**/hooks/*.py", "sensor", "hook script"),
    ("**/.pre-commit-config.yaml", "sensor", "pre-commit hooks"),
    ("**/.gitleaks.toml", "sensor", "gitleaks config"),
    ("**/.github/workflows/*.y*ml", "sensor", "CI workflow"),
    ("**/.github/CODEOWNERS", "sensor", "required reviewers"),
    ("**/.checkov*", "sensor", "checkov config"),
    ("**/*.rego", "sensor", "OPA/Conftest policy"),
    ("**/.eslintrc*", "sensor", "linter"),
    ("**/ruff.toml", "sensor", "linter"),
    ("**/audit*.py", "sensor", "audit logging"),
]
BLIND_SPOTS = [
    "managed settings outside the repo (for example C:\\Program Files\\ClaudeCode, /etc/claude-code)",
    "server-side or admin-console policy, network egress controls, branch protection",
    "bespoke scripts and CI steps not named like the patterns above",
    "guides that live in wikis or chat, not in files",
]


@dataclass
class Item:
    path: str
    kind: str
    what: str
    note: str = ""


def _walk(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            yield Path(dirpath, name)


def _match(rel: str, pattern: str) -> bool:
    # fnmatch's "*" crosses "/", so "**/x" also matches a top-level "x"
    return fnmatch.fnmatchcase(rel, pattern) or (pattern.startswith("**/") and fnmatch.fnmatchcase(rel, pattern[3:]))


def _summarize_settings(path: Path) -> str:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "unreadable or not valid JSON"
    parts = []
    perms = data.get("permissions", {}) if isinstance(data, dict) else {}
    for k in ("deny", "ask", "allow"):
        if perms.get(k):
            parts.append(f"{len(perms[k])} {k} rules")
    hooks = data.get("hooks", {}) if isinstance(data, dict) else {}
    if hooks:
        parts.append("hooks: " + ", ".join(f"{ev}({sum(len(h.get('hooks', [])) for h in hs)})" for ev, hs in hooks.items()))
    for k in ("allowedMcpServers", "deniedMcpServers"):
        if k in data:
            parts.append(f"{k}: {len(data[k])}")
    return "; ".join(parts) or "no permissions or hooks"


def discover(root: Path) -> list[Item]:
    items: list[Item] = []
    seen: set[tuple[str, str]] = set()
    for f in _walk(root):
        rel = f.relative_to(root).as_posix()
        for pattern, kind, what in GUIDE_PATTERNS + SENSOR_PATTERNS:
            if _match(rel, pattern) and (rel, kind) not in seen:
                seen.add((rel, kind))
                note = _summarize_settings(f) if f.suffix == ".json" and "settings" in f.name else ""
                items.append(Item(rel, kind, what, note))
    return items


def render(root: Path, items: list[Item]) -> str:
    out = [f"Harness inventory: {root}", ""]
    for kind, title in (("guide", "GUIDES (feedforward: tell the agent what to do)"),
                        ("sensor", "SENSORS (feedback: check what the agent did)")):
        group = [i for i in items if i.kind == kind]
        out.append(f"{title}: {len(group)}")
        collapsed = _collapse(group)
        out += [f"  {i.path:60} {i.what}" + (f" [{i.note}]" if i.note else "") for i in collapsed]
        out.append("")
    out.append("NOT VISIBLE from files (ask the owner):")
    out += [f"  - {b}" for b in BLIND_SPOTS]
    out += ["", "Next: follow skills/onboard-harness/SKILL.md (step 2: extract intents)."]
    return "\n".join(out)


def _collapse(group: list[Item], limit: int = 6) -> list[Item]:
    """Many SKILL.md files would drown the list: show a few then a count per kind."""
    by_what: dict[str, list[Item]] = {}
    for i in group:
        by_what.setdefault(i.what, []).append(i)
    out = []
    for what, members in by_what.items():
        out += members[:limit]
        if len(members) > limit:
            out.append(Item(f"... and {len(members) - limit} more", members[0].kind, what))
    return out


def scaffold(root: Path, items: list[Item], template: Path) -> str:
    inventory = ["# Inventory found by `mutagen discover` (guides and sensors to link in steps 3-4):"]
    inventory += [f"#   {i.kind:6} {i.path}" + (f"  [{i.note}]" if i.note else "") for i in items]
    text = template.read_text(encoding="utf-8")
    head, sep, rest = text.partition("[mutagen]")
    return head + "\n".join(inventory) + "\n\n" + sep + rest
