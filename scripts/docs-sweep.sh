#!/usr/bin/env bash
# docs-sweep — product tree. The product copy has no docs/work/; Archive when:
# fields live in the workshop at the repo root. Sweep from the repo root with
# `make docs-work-sweep` (#339).
set -euo pipefail

echo "docs-sweep: product docs/ has no docs/work/ (workshop only at repo root)."
echo "docs-sweep: run \`make docs-work-sweep\` from the repository root to check Archive when: fields."
exit 0
