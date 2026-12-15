#!/usr/bin/env bash
# Release dev -> main. main holds code only: docs/ is stripped on every release.
# Usage: scripts/release.sh v0.0.0 "M0 foundations"
set -euo pipefail
tag="${1:?tag required}"; title="${2:?title required}"
[[ -z "$(git status --porcelain)" ]] || { echo "working tree not clean"; exit 1; }
git checkout -q main
git merge --no-ff --no-commit dev || true          # docs modify/delete conflicts are expected
git rm -r -q -f --ignore-unmatch docs               # resolves docs conflicts by deletion
if git diff --name-only --diff-filter=U | grep -q .; then
  echo "non-docs merge conflicts:"; git diff --name-only --diff-filter=U; exit 1
fi
git commit -q -m "release: ${title}"
git tag -a "$tag" -m "$title"
git checkout -q dev
echo "released $tag on main (docs stripped)"
