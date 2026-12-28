#!/usr/bin/env bash
# Prints one version's section of CHANGELOG.md, without its heading.
#   scripts/changelog-section.sh 0.1.0
set -euo pipefail
cd "$(dirname "$0")/.."
awk -v v="${1:?version}" '
  /^## / { on = ($2 == v); next }
  on     { print; n++ }
  END    { exit !n }
' CHANGELOG.md
