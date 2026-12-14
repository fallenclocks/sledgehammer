#!/usr/bin/env bash
# Repo content guard (CLEAN_ROOM.md). Fails when git tracks game or binary files,
# executables under any name, files over 1 MiB, or local recon scratch.
# Usage: scripts/content-guard.sh   (run from the repository root)
set -euo pipefail

# Small hand-written fixtures that look binary. Each entry needs a note on how it was made.
allowed=(
)

is_allowed() {
  local f="$1" a
  for a in "${allowed[@]:-}"; do [[ "$a" == "$f" ]] && return 0; done
  return 1
}

bad=0
while IFS= read -r -d '' f; do
  [[ -f "$f" ]] || continue
  is_allowed "$f" && continue
  lower="${f,,}"
  case "$lower" in
    .sledgehammer-local/*)
      echo "::error file=$f::local recon scratch is tracked in git"; bad=1; continue ;;
    *.exe|*.dll|*.sys|*.pdb|*.dmp|*.mdmp|*.bin|*.pak|*.rpf|*.ysc|*.zip|*.7z|*.rar|*.minizip|*.tar.gz|*.tgz|*.tar|*.slt|*.modelbin|*.swatchbin|*.materialbin|*.shaderbin|*.pb|*.str|*.bxml|*.sqlite|*.sqlite3|*.db|*.key|*.pem|*.pfx|*.snk|*.gpr|*.rep|*.rep/*|*.jar|*.class)
      echo "::error file=$f::binary or game-format file is tracked in git"; bad=1 ;;
  esac
  magic=$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n')
  if [[ "$magic" == 4d5a* || "$magic" == 7f454c46 ]]; then
    echo "::error file=$f::file has an executable header (PE or ELF)"; bad=1
  fi
  size=$(wc -c < "$f")
  if (( size > 1048576 )); then
    echo "::error file=$f::file over 1 MiB is tracked in git"; bad=1
  fi
done < <(git ls-files -z)

if (( bad == 0 )); then echo "content guard: ok"; fi
exit $bad
