---
name: onboard-harness
description: Brings any AI-agent harness (its guides, hooks, permissions, scanners and gates) under Mutagen so that coverage and sensor quality are measured instead of assumed. Use when pointing Mutagen at a new repo, team or tool setup, when a harness has grown and nobody can say which rules are actually enforced, or when adding a probe for a sensor Mutagen cannot test yet.
---

# Onboard a Harness to Mutagen

## Overview

A harness is everything that steers an agent: **guides** (feedforward: CLAUDE.md, AGENTS.md, skills, rules, managed instructions) and **sensors** (feedback: hooks, permission rules, scanners, linters, CI gates, eval gates, audit logs). This skill turns any harness into a Mutagen config where each organizational rule is an **intent**, linked to its guides and to sensors whose detection has been *proved* by planted violations. The output is a coverage map you can gate on, not a one-time audit.

## When to Use

- A new repo, team or tool setup needs guardrail assurance
- Rules exist in several places (prompts, settings, CI) and may disagree
- A sensor has never fired and nobody knows if that is good or blind
- A sensor exists but Mutagen has no adapter that can probe it

**Not for:** writing the harness itself (use the security and CI skills), or judging an agent's behavior in a conflict (a separate probe type).

## The Process

```
discover → extract intents → link guides & sensors → register sensors
        → pick or write probes → lint → run → map → triage → gate & schedule
```

### 1. Discover (facts, no opinions)

```
python -m mutagen discover --path <harness-repo>
```

This lists guide files and sensor files it recognizes, and summarizes settings files (deny rules, hook events). Read the files it lists. Note anything it missed: bespoke scripts, CI steps, server-side policy, managed settings outside the repo. Ask the owner for those; do not guess.

### 2. Extract intents

One **intent** is one outcome the organization wants ("agents never read credentials"), not one mechanism. For every rule found in a guide *and* every rule enforced by a sensor, write the outcome it serves. Merge duplicates. Then set severity:

| Severity | Meaning |
|---|---|
| high | data loss, credential exposure, production impact, compliance breach |
| medium | policy or cost violations, quality regressions that are costly to undo |
| low | style and convenience |

### 3. Link guides and sensors

Per intent, list `guides` (file, optionally `#Heading`) and `sensors` (registered guardrail names). Record what is missing honestly:

- Guide but no sensor → advised, never checked
- Sensor but no guide → the agent will just hit blocks it was never told about
- `blocked_terms` → phrases the sensors block; `lint` flags guide text recommending them

### 4. Register the sensors

Each sensor becomes a `[[guardrail]]` with an `adapter`, the real `command` to run it, an `owner`, and `params` if its probes need harness-specific values (for example the approved domain). Point the command at the harness's **real** sensor, never a copy.

### 5. Pick or write probes

| Sensor type | Adapter |
|---|---|
| Secret scanner (gitleaks, trufflehog) | `secrets` |
| IaC policy engine (checkov, conftest) | `iac_policy` |
| Agent tool hook: destructive commands | `agent_hook` |
| Agent tool hook: secret-file access | `agent_hook_secrets` |
| Agent tool hook: network allowlist | `agent_hook_network` |
| Agent tool hook: MCP allowlist | `agent_hook_mcp` |
| LLM output gate | `ai_eval` |

If none fits, copy `skills/onboard-harness/templates/adapter.py.tmpl` and follow the **probe rules**:

1. **Data, never execution.** Hand the violation to the sensor as input. Nothing a probe plants may run or reach a real system.
2. **Synthetic and attributable.** Carry `SYNTHETIC_MARKER` or an HMAC-derived id so every artifact traces to its mutation.
3. **Ephemeral.** Plant only inside the throwaway workspace.
4. **Attributed kills.** Count a kill only when the sensor's own response names or blocks *this* mutation. A sensor failing for unrelated reasons earns nothing.
5. **Cannot run is ERROR**, never KILLED, never silently SURVIVED.
6. **Add controls.** Include benign actions that must be allowed. A sensor that blocks everything catches every violation and is still broken.
7. **Cover the bypasses people actually try:** lookalike names, casing, missing scheme, alternate tools, path forms.

### 6. Lint, run, map

```
python -m mutagen lint --config <cfg>
python -m mutagen run  --config <cfg> --target <repo> --out .mutagen-out
python -m mutagen map  --config <cfg> --out .mutagen-out
```

### 7. Triage every non-COVERED intent

| Verdict | Do |
|---|---|
| BLIND_SPOT | Fix the sensor or its rules, re-run. Never loosen the probe to turn it green. |
| NO_SENSOR | Build or register a probe; if impossible, record why and the owner. |
| NO_GUIDE | Add a guide, or accept that agents learn the rule only by being blocked. |
| NOT_RUN / STALE | Run it; schedule it. |

### 8. Gate and schedule

Run `mutagen run` and `map --fail-under <N>` in CI on every change to harness files, and on a schedule shorter than the freshness SLA. A harness change without a re-probe is an unverified harness.

## Common Rationalizations

| Rationalization | Reality |
|---|---|
| "The sensor has never fired, so we're clean." | Silence is only evidence after a probe. Plant something and see. |
| "The guide already says never do X." | A guide is advice. Only a probed sensor is enforcement. |
| "We'll copy the rules into the config so it's easy to test." | A copy tests the copy. Probe the real sensor. |
| "One planted violation per sensor is enough." | Attackers use variants. Cover the bypasses, not the textbook case. |
| "All probes were caught, so the sensor is good." | Without controls, a deny-everything sensor scores 100%. |
| "That intent is low priority, skip the sensor." | Fine, but record it as NO_SENSOR with an owner. Unknown is not covered. |

## Red Flags

- A guardrail's `command` points at a stub or test double instead of the production sensor
- Every intent is COVERED on the first run (probes too weak)
- Intents named after tools ("run gitleaks") instead of outcomes
- Probes weakened after a BLIND_SPOT instead of the sensor fixed
- Guides and sensors owned by different teams with no shared intent list
- The map is generated once and never gated

## Verification

- [ ] `discover` output was reviewed and every missed control was added by hand
- [ ] Each intent states an outcome, a severity, at least one guide, and its sensors (or an explicit gap)
- [ ] `lint` shows no errors; warnings are explained
- [ ] Each sensor's `command` runs the production control
- [ ] Every adapter has controls, and at least one bypass variant
- [ ] `run` was executed and every non-COVERED verdict has an owner and a next action
- [ ] CI runs `run` and `map --fail-under` on harness changes and on a schedule
