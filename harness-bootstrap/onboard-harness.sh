#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "Usage: $0 TARGET_PROJECT [codex|claude|both]"
  exit 2
fi

target="$(realpath "$1")"
agent="${2:-both}"
source_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/skill/onboard-harness"

if [[ ! -d "$target" ]]; then
  echo "Target project directory not found: $target" >&2
  exit 1
fi

if [[ ! -f "$source_dir/SKILL.md" ]]; then
  echo "Skill not found: $source_dir/SKILL.md" >&2
  exit 1
fi

case "$agent" in
  codex)
    destinations=("$target/.agents/skills/onboard-harness")
    ;;
  claude)
    destinations=("$target/.claude/skills/onboard-harness")
    ;;
  both)
    destinations=(
      "$target/.agents/skills/onboard-harness"
      "$target/.claude/skills/onboard-harness"
    )
    ;;
  *)
    echo "Agent must be codex, claude, or both." >&2
    exit 2
    ;;
esac

for destination in "${destinations[@]}"; do
  mkdir -p "$destination"
  cp -a "$source_dir/." "$destination/"
  echo "Installed: $destination"
done