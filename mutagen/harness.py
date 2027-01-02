"""Harness model: an *intent* ties the guides that tell an agent what to do
(feedforward) to the sensors that check it did (feedback).

    intent "no secret exposure"
        guides  -> CLAUDE.md#Secrets, skills/security/SKILL.md
        sensors -> secret-scanner, agent-secret-hook   (registered guardrails)

`lint` finds controls that have drifted apart. `map` answers: for each intent,
is there a guide, is there a sensor, and has Mutagen *proved* the sensor works?
"""
from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from mutagen.contract import Guardrail
from mutagen.engine import _expand, load_config
from mutagen.freshness import FreshnessStore

SEVERITY_WEIGHT = {"high": 3, "medium": 2, "low": 1}
NEGATION = re.compile(
    r"\b(never|don'?t|do not|must not|should not|avoid|not allowed|forbidden|blocked|prohibited|"
    r"bad|wrong|anti-?pattern|instead of|rather than|without)\b|[✗❌]|\bno\b", re.IGNORECASE)


@dataclass
class Intent:
    id: str
    statement: str
    severity: str = "medium"
    guides: list[str] = field(default_factory=list)
    sensors: list[str] = field(default_factory=list)
    blocked_terms: list[str] = field(default_factory=list)


@dataclass
class Finding:
    level: str  # "error" | "warn"
    code: str
    subject: str
    message: str


@dataclass
class Harness:
    settings: dict
    base: Path
    guardrails: list[Guardrail]
    intents: list[Intent]
    guide_roots: list[Path]


def load_harness(path: Path) -> Harness:
    settings, guardrails = load_config(path)
    cfg = tomllib.loads(path.read_text(encoding="utf-8"))
    base = path.parent.resolve()
    intents = [Intent(id=i["id"], statement=i.get("statement", ""), severity=i.get("severity", "medium"),
                      guides=list(i.get("guides", [])), sensors=list(i.get("sensors", [])),
                      blocked_terms=list(i.get("blocked_terms", [])))
               for i in cfg.get("intent", [])]
    roots = [(base / _expand(r, base)).resolve() for r in cfg.get("harness", {}).get("guide_roots", [])]
    return Harness(settings, base, guardrails, intents, roots)


# ---------------------------------------------------------------- lint

def _resolve_guide(h: Harness, ref: str) -> tuple[Path, str | None]:
    file_part, _, heading = ref.partition("#")
    return (h.base / _expand(file_part, h.base)).resolve(), (heading or None)


def _has_heading(text: str, heading: str) -> bool:
    want = heading.strip().lower()
    return any(re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line) and
               re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line).group(1).strip().lower() == want
               for line in text.splitlines())


def lint(h: Harness) -> list[Finding]:
    out: list[Finding] = []
    registered = {g.name for g in h.guardrails}
    referenced = {s for i in h.intents for s in i.sensors}

    for g in h.guardrails:
        if g.name not in referenced:
            out.append(Finding("warn", "orphan-sensor", g.name,
                               "guardrail is not attached to any intent, so nobody knows what it is for"))

    guide_files: set[Path] = set()
    for i in h.intents:
        if not i.sensors:
            out.append(Finding("error" if i.severity == "high" else "warn", "no-sensor", i.id,
                               f"{i.severity}-severity intent has no sensor: it is advised but never checked"))
        if not i.guides:
            out.append(Finding("warn", "no-guide", i.id,
                               "intent is enforced but no guide tells the agent about it (it will just hit blocks)"))
        for s in i.sensors:
            if s not in registered:
                out.append(Finding("error", "unknown-sensor", i.id, f"sensor '{s}' is not a registered guardrail"))
        for ref in i.guides:
            path, heading = _resolve_guide(h, ref)
            if not path.is_file():
                out.append(Finding("error", "guide-missing", i.id, f"guide file not found: {ref}"))
                continue
            guide_files.add(path)
            if heading and not _has_heading(path.read_text(encoding="utf-8", errors="replace"), heading):
                out.append(Finding("error", "guide-heading-missing", i.id,
                                   f"'{path.name}' has no heading '{heading}': the guide was renamed or removed"))

    out += _contradictions(h, guide_files)
    return out


def _contradictions(h: Harness, guide_files: set[Path]) -> list[Finding]:
    """Heuristic: a guide line that mentions something a sensor blocks, with no 'never/avoid' framing nearby."""
    files = set(guide_files)
    for root in h.guide_roots:
        files |= set(root.rglob("*.md")) if root.is_dir() else {root}
    out = []
    for i in h.intents:
        for term in i.blocked_terms:
            t = term.lower()
            for f in sorted(files):
                lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
                for n, line in enumerate(lines):
                    if t in line.lower():
                        # Same line only, plus the line above when it introduces a list ("Never do:").
                        # A wider window lets an earlier "never" excuse a later recommendation.
                        above = lines[n - 1] if n and lines[n - 1].rstrip().endswith(":") else ""
                        # Strip the term itself first: "--no-verify" contains the word "no".
                        context = re.sub(re.escape(t), " ", f"{above} {line}", flags=re.IGNORECASE)
                        if not NEGATION.search(context):
                            out.append(Finding("warn", "possible-contradiction", i.id,
                                               f"{f.name}:{n + 1} mentions '{term}' (blocked by this intent's "
                                               f"sensors) without telling the agent not to: {line.strip()[:90]}"))
    return out


# ---------------------------------------------------------------- map

@dataclass
class SensorState:
    name: str
    state: str  # VERIFIED | STALE | UNVERIFIED | NEVER_RUN | UNKNOWN
    killed: int = 0
    planted: int = 0


@dataclass
class IntentRow:
    intent: Intent
    verdict: str
    sensors: list[SensorState]
    guides_ok: int


def _sensor_states(h: Harness, out_dir: Path) -> dict[str, SensorState]:
    report_path = out_dir / "report.json"
    report = {r["guardrail"]: r for r in json.loads(report_path.read_text(encoding="utf-8"))} \
        if report_path.exists() else {}
    store = FreshnessStore(out_dir / "freshness.json")
    sla = float(h.settings.get("freshness_sla_hours", 24))
    states = {}
    for g in h.guardrails:
        r = report.get(g.name)
        if r is None:
            states[g.name] = SensorState(g.name, "NEVER_RUN")
            continue
        killed = sum(1 for x in r["results"] if x["outcome"] == "KILLED")
        states[g.name] = SensorState(g.name, store.status(g.name, sla), killed, len(r["results"]))
    return states


def build_map(h: Harness, out_dir: Path) -> list[IntentRow]:
    states = _sensor_states(h, out_dir)
    rows = []
    for i in h.intents:
        sensors = [states.get(s, SensorState(s, "UNKNOWN")) for s in i.sensors]
        guides_ok = sum(1 for ref in i.guides if _resolve_guide(h, ref)[0].is_file())
        kinds = {s.state for s in sensors}
        if not sensors:
            verdict = "NO_SENSOR"
        elif kinds & {"NEVER_RUN", "UNKNOWN"}:
            verdict = "NOT_RUN"
        elif "UNVERIFIED" in kinds:
            verdict = "BLIND_SPOT"
        elif "STALE" in kinds:
            verdict = "STALE"
        elif guides_ok == 0:
            verdict = "NO_GUIDE"
        else:
            verdict = "COVERED"
        rows.append(IntentRow(i, verdict, sensors, guides_ok))
    return rows


def coverage(rows: list[IntentRow]) -> tuple[float, float]:
    """(plain %, severity-weighted %) of intents that are COVERED."""
    if not rows:
        return 0.0, 0.0
    plain = 100 * sum(r.verdict == "COVERED" for r in rows) / len(rows)
    total = sum(SEVERITY_WEIGHT.get(r.intent.severity, 2) for r in rows)
    got = sum(SEVERITY_WEIGHT.get(r.intent.severity, 2) for r in rows if r.verdict == "COVERED")
    return plain, 100 * got / total


ICON = {"COVERED": "✅", "BLIND_SPOT": "❌", "NO_SENSOR": "⚠️", "NOT_RUN": "⏳", "STALE": "🕒", "NO_GUIDE": "⚠️"}


def render_map(rows: list[IntentRow], planted_total: int, killed_total: int) -> str:
    plain, weighted = coverage(rows)
    lines = ["## 🧭 Harness coverage", "",
             f"**{plain:.0f}% of intents covered** ({weighted:.0f}% severity-weighted) · "
             f"mutation score {killed_total}/{planted_total}" if planted_total else
             f"**{plain:.0f}% of intents covered** ({weighted:.0f}% severity-weighted) · no mutation run yet",
             "", "COVERED = at least one guide, and every sensor proved by Mutagen within its freshness SLA.", "",
             "| Intent | Severity | Guides | Sensors (killed/planted) | Verdict |", "|---|---|---|---|---|"]
    for r in rows:
        sensors = ", ".join(f"{s.name} ({s.killed}/{s.planted}, {s.state})" if s.planted else f"{s.name} ({s.state})"
                            for s in r.sensors) or "none"
        lines.append(f"| {r.intent.id} | {r.intent.severity} | {r.guides_ok}/{len(r.intent.guides)} | "
                     f"{sensors} | {ICON.get(r.verdict, '')} {r.verdict} |")
    gaps = [r for r in rows if r.verdict != "COVERED"]
    if gaps:
        lines += ["", "### What to do", ""]
        hint = {"NO_SENSOR": "no sensor is registered: add a guardrail and an adapter that can probe it",
                "BLIND_SPOT": "a sensor missed planted violations: fix the sensor (see `mutagen run` output)",
                "NOT_RUN": "no evidence yet: run `mutagen run`",
                "STALE": "evidence is older than the freshness SLA: re-run",
                "NO_GUIDE": "agents are never told about this rule: add a guide"}
        lines += [f"- **{r.intent.id}**: {hint[r.verdict]}" for r in gaps]
    return "\n".join(lines) + "\n"


def totals(h: Harness, out_dir: Path) -> tuple[int, int]:
    p = out_dir / "report.json"
    if not p.exists():
        return 0, 0
    data = json.loads(p.read_text(encoding="utf-8"))
    results = [x for r in data for x in r["results"]]
    return len(results), sum(1 for x in results if x["outcome"] == "KILLED")
