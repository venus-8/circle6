#!/usr/bin/env bash
# docs-check — plain shell, no AI, no network. Verifies the docs/ tree
# against the repo's docs rules.
#
# Output contract: the full report goes to .docs-check.log (gitignored,
# unfiltered). stdout is a short deterministic summary. Judge this script by
# its EXIT CODE, not by its stdout text — empty stdout with exit 1 means
# something failed silently on stdout; open .docs-check.log for the detail.
#
# Exit 0  = clean (warnings allowed).
# Exit 1  = at least one FAIL.
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

log_file=".docs-check.log"
: > "$log_file"

fails=0
warns=0

log() { printf '%s\n' "$*" >>"$log_file"; }
fail() { fails=$((fails + 1)); log "FAIL: $*"; }
warn() { warns=$((warns + 1)); log "WARN: $*"; }

log "docs-check run: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
log "repo: $repo_root"
log ""

# ---------------------------------------------------------------------------
# Collect the doc set.
# ---------------------------------------------------------------------------
all_docs=$(find docs -type f -name '*.md' | sort)
work_docs=$(printf '%s\n' "$all_docs" | grep '^docs/work/' || true)
history_entry_docs=$(printf '%s\n' "$all_docs" | grep '^docs/codemap/history/' || true)
append_only_docs="$(printf '%s\n' "$all_docs" | grep '^docs/log/' || true)
docs/codemap/history.md
$history_entry_docs"
living_docs=$(printf '%s\n' "$all_docs" | grep -v '^docs/work/' | grep -v '^docs/log/' | grep -v '^docs/archive/' | grep -v -x 'docs/codemap/history.md' | grep -v '^docs/codemap/history/' || true)

is_append_only() {
    printf '%s\n' "$append_only_docs" | grep -qx "$1"
}

# ---------------------------------------------------------------------------
# 1. Every doc under docs/ must be reachable from docs/README.md.
#    (docs/README.md itself, docs/archive/ contents, and individual
#    docs/codemap/history/ entries are exempt — the archive index owns
#    archive entries, and history/ has no index by design: sorted filenames
#    ARE the index, per docs/codemap/README.md.)
# ---------------------------------------------------------------------------
index="docs/README.md"
if [ -f "$index" ]; then
    for f in $all_docs; do
        [ "$f" = "$index" ] && continue
        case "$f" in
            docs/archive/*) continue ;;
            docs/codemap/history/*) continue ;;
        esac
        base="$(basename "$f")"
        if ! grep -qF "$base" "$index" && ! grep -qF "$f" "$index"; then
            fail "$f is not referenced from $index"
        fi
    done
else
    fail "$index does not exist"
fi

# ---------------------------------------------------------------------------
# 2. Freshness stamp present, and bumped when the file changed in this diff.
# ---------------------------------------------------------------------------
today="$(date -u +%Y-%m-%d)"
base_ref=""
if git rev-parse --verify -q origin/main >/dev/null; then
    base_ref="origin/main"
elif git rev-parse --verify -q main >/dev/null; then
    base_ref="main"
fi
changed_files=""
if [ -n "$base_ref" ]; then
    merge_base="$(git merge-base HEAD "$base_ref" 2>/dev/null || true)"
    if [ -n "$merge_base" ]; then
        changed_files="$(git diff --name-only "$merge_base"...HEAD 2>/dev/null || true)"
        changed_files="$changed_files
$(git diff --name-only HEAD 2>/dev/null || true)
$(git diff --name-only --cached 2>/dev/null || true)"
    fi
fi

# git names paths from the work tree root. Paths below are relative to this
# script's root (the parent of scripts/). When that root is not the work tree
# root, drop the prefix so a changed docs/ file still matches. A checkout
# whose root is this directory, or no checkout, is left as-is. This does not
# read a file outside this directory.
if [ -n "$changed_files" ]; then
    git_top="$(git rev-parse --show-toplevel 2>/dev/null || true)"
    if [ -n "$git_top" ] && [ "$git_top" != "$repo_root" ]; then
        git_prefix="${repo_root#"$git_top"/}/"
        changed_files="$(printf '%s\n' "$changed_files" | sed "s|^${git_prefix}||")"
    fi
fi

ninety_days_ago="$(date -u -v-90d +%Y-%m-%d 2>/dev/null || date -u -d '90 days ago' +%Y-%m-%d 2>/dev/null || echo '')"

for f in $living_docs; do
    [ -f "$f" ] || continue
    stamp_line="$(grep -m1 '^> Status:' "$f" || true)"
    if [ -z "$stamp_line" ]; then
        fail "$f has no freshness stamp (> Status: ... · Last verified: ...)"
        continue
    fi
    stamp_date="$(printf '%s' "$stamp_line" | sed -n 's/.*Last verified: \([0-9-]*\).*/\1/p')"
    if [ -z "$stamp_date" ]; then
        fail "$f's freshness stamp has no parseable Last verified date"
        continue
    fi
    if printf '%s\n' "$changed_files" | grep -qx "$f"; then
        if [ "$stamp_date" != "$today" ]; then
            fail "$f changed in this diff but Last verified ($stamp_date) was not bumped to today ($today)"
        fi
    fi
    if [ -n "$ninety_days_ago" ] && [ "$stamp_date" \< "$ninety_days_ago" ]; then
        warn "$f's freshness stamp ($stamp_date) is older than 90 days"
    fi
done

# ---------------------------------------------------------------------------
# 3. docs/work/ docs must carry a resolvable Archive when:.
# ---------------------------------------------------------------------------
for f in $work_docs; do
    [ -f "$f" ] || continue
    line="$(grep -m1 'Archive when:' "$f" || true)"
    if [ -z "$line" ]; then
        fail "$f is in docs/work/ but has no 'Archive when:' field"
        continue
    fi
    if ! printf '%s' "$line" | grep -qE 'Archive when: (#[0-9]+ closes|[0-9]{4}-[0-9]{2}-[0-9]{2}|never)'; then
        fail "$f's 'Archive when:' is not one of the three resolvable forms (#NN closes / YYYY-MM-DD / never)"
    fi
done

# ---------------------------------------------------------------------------
# 4. Size cap — warn only, living docs over ~200 lines.
# ---------------------------------------------------------------------------
for f in $living_docs; do
    [ -f "$f" ] || continue
    lines=$(wc -l < "$f" | tr -d ' ')
    if [ "$lines" -gt 200 ]; then
        warn "$f is $lines lines (over the 200-line living-doc guideline)"
    fi
done

# ---------------------------------------------------------------------------
# 5. Banned sentence classes (greppable subset).
# ---------------------------------------------------------------------------
# 5a. Ticket/version status words in LIVING docs only (append-only logs are
#     dated history and are allowed to say what shipped/was decided when).
status_pattern='\b(currently tracked as|blocked on|is now open|is currently open)\b'
for f in $living_docs; do
    [ -f "$f" ] || continue
    hit=$(grep -inE "$status_pattern" "$f" || true)
    if [ -n "$hit" ]; then
        fail "$f contains ticket-status language: $(printf '%s' "$hit" | head -1)"
    fi
done

# 5b. Relative time words with no adjacent absolute date, living docs only.
relative_pattern='\b(currently|now|recently|as of today)\b'
for f in $living_docs; do
    [ -f "$f" ] || continue
    hit=$(grep -inE "$relative_pattern" "$f" | grep -vE '[0-9]{4}-[0-9]{2}-[0-9]{2}' || true)
    if [ -n "$hit" ]; then
        warn "$f uses a relative-time word with no absolute date nearby: $(printf '%s' "$hit" | head -1)"
    fi
done

# 5c. Line-number / line-count callouts.
count_pattern='~?[0-9]+[[:space:]]*lines?\b|:[0-9]+\)'
for f in $all_docs; do
    [ -f "$f" ] || continue
    hit=$(grep -inE "$count_pattern" "$f" | grep -viE 'CFBundleShortVersionString|https?://' || true)
    if [ -n "$hit" ]; then
        warn "$f may cite a line count/number: $(printf '%s' "$hit" | head -1)"
    fi
done

# 5d. Version/build numbers outside append-only logs.
version_pattern='\bv?[0-9]+\.[0-9]+\.[0-9]+\b'
for f in $living_docs; do
    [ -f "$f" ] || continue
    is_append_only "$f" && continue
    hit=$(grep -inE "$version_pattern" "$f" || true)
    if [ -n "$hit" ]; then
        warn "$f may cite a version number (only docs/log/release-log/ should): $(printf '%s' "$hit" | head -1)"
    fi
done

# ---------------------------------------------------------------------------
# 6. docs/codemap/history/ per-decision files: D-number uniqueness (D124,
#    #187), and no new entry sneaks into the frozen docs/codemap/history.md.
# ---------------------------------------------------------------------------
history_frozen_file="docs/codemap/history.md"
history_dir="docs/codemap/history"

frozen_max=""
if [ -f "$history_frozen_file" ]; then
    frozen_max="$(grep -m1 -oE 'Frozen at D[0-9]+' "$history_frozen_file" | grep -oE '[0-9]+' || true)"
fi

if [ -f "$history_frozen_file" ] && [ -z "$frozen_max" ]; then
    fail "$history_frozen_file has no parseable 'Frozen at D<N>' header"
elif [ -n "$frozen_max" ]; then
    # 6a. No entry in the frozen file may declare a D-number past the freeze point.
    over_frozen="$(grep -oE '\*\*D[0-9]+' "$history_frozen_file" | grep -oE '[0-9]+' | sort -un | awk -v max="$frozen_max" '$1 > max {print; exit}')"
    if [ -n "$over_frozen" ]; then
        fail "$history_frozen_file has a new entry (D$over_frozen) appended past its freeze point (D$frozen_max) — new decisions belong in $history_dir/"
    fi
fi

if [ -n "$history_entry_docs" ]; then
    dnum_map=""
    for f in $history_entry_docs; do
        [ -f "$f" ] || continue
        base="$(basename "$f")"
        fname_num="$(printf '%s' "$base" | sed -nE 's/^D([0-9]+)-.+\.md$/\1/p')"
        if [ -z "$fname_num" ]; then
            fail "$f does not match the required $history_dir/D<N>-<slug>.md naming"
            continue
        fi
        content_num="$(grep -m1 -oE '\*\*D[0-9]+' "$f" | grep -oE '[0-9]+' || true)"
        if [ -z "$content_num" ]; then
            fail "$f has no '**D<N>' decision declaration in its body"
            continue
        fi
        if [ "$fname_num" != "$content_num" ]; then
            fail "$f is named D$fname_num but its body declares D$content_num"
        fi
        if [ -n "$frozen_max" ] && [ "$fname_num" -le "$frozen_max" ]; then
            fail "$f reuses D$fname_num, already used in the frozen $history_frozen_file (frozen at D$frozen_max)"
        fi
        dnum_map="$dnum_map
$fname_num $f"
    done

    # 6b. Duplicate D-numbers across docs/codemap/history/ files.
    dupe_nums="$(printf '%s\n' "$dnum_map" | awk 'NF{print $1}' | sort -n | uniq -d)"
    for n in $dupe_nums; do
        dupe_files="$(printf '%s\n' "$dnum_map" | awk -v n="$n" '$1==n{print $2}' | tr '\n' ' ')"
        fail "D$n is claimed by more than one file in $history_dir/: $dupe_files"
    done
fi

# ---------------------------------------------------------------------------
# 7. .gitattributes must not carry merge=union on ANY path, no exceptions.
#    GitHub's own merge does not honour .gitattributes merge drivers at all,
#    so merge=union only ever resolves a conflict on a contributor's own
#    machine — the PR page still paints CONFLICTING (#248). This guard exists
#    so the trap cannot silently come back; the fix is always to convert the
#    path to one file per entry, never to re-add the attribute. Workshop
#    changelog fragments live outside this tree (repo-root docs/work/changelog.d/).
# ---------------------------------------------------------------------------
if [ -f ".gitattributes" ]; then
    while IFS= read -r line; do
        case "$line" in
            \#*|'') continue ;;
        esac
        case "$line" in
            *merge=union*)
                attr_path="$(printf '%s' "$line" | awk '{print $1}')"
                fail ".gitattributes sets merge=union on $attr_path — GitHub's merge does not honour merge drivers; convert $attr_path to one file per entry instead"
                ;;
        esac
    done < ".gitattributes"
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
log ""
log "Totals: $fails fail(s), $warns warn(s)."

if [ "$fails" -gt 0 ]; then
    echo "docs-check: $fails fail(s), $warns warn(s) — see $log_file"
    exit 1
fi
echo "docs-check: clean, $warns warn(s) — see $log_file"
exit 0
