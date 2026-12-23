#!/usr/bin/env bash
set -euo pipefail

# Configure only as the environment's maintenance hook, before the task starts.
# Setup is idempotent and refreshes the locked graph for the selected checkout.
readonly REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -eq 1 && "$1" == --cargo-inputs-only ]]; then
    exec bash "$REPO_ROOT/scripts/run_codex.sh" python3 -I -S tools/codex/cargo_inputs.py provision
fi
exec bash "$REPO_ROOT/scripts/setup_codex_environment.sh" "$@"
