#!/usr/bin/env bash
# Repo content guard (CLEAN_ROOM.md). Fails when git tracks game or binary files,
# pictures (a recording's screenshots show the game), executables under any name, files
# over 1 MiB, local recon scratch, or a per-build JSON artifact (one that describes one
# executable) outside a fixtures folder.
# Usage: scripts/content-guard.sh   (run from the repository root)
set -euo pipefail

# Small hand-written fixtures that look binary, and pictures drawn by hand. Each entry
# needs a note on how it was made.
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
    .sledgehammer-local/*|*/.sledgehammer-local/*)
      echo "::error file=$f::local recon scratch is tracked in git"; bad=1; continue ;;
    *.exe|*.dll|*.sys|*.pdb|*.dmp|*.mdmp|*.bin|*.pak|*.utoc|*.ucas|*.rpf|*.ysc|*.zip|*.7z|*.rar|*.minizip|*.tar.gz|*.tgz|*.tar|*.slt|*.modelbin|*.swatchbin|*.materialbin|*.shaderbin|*.pb|*.str|*.bxml|*.sqlite|*.sqlite3|*.db|*.key|*.pem|*.pfx|*.snk|*.gpr|*.rep|*.rep/*|*.jar|*.class|*.wav|*.shtrace|*.srt|*.vtt|*.shrt|*.map|*.obj|*.lib|*.exp|*.ilk)
      echo "::error file=$f::binary or game-format file is tracked in git"; bad=1 ;;
    *.jpg|*.jpeg|*.png|*.bmp|*.gif|*.webp|*.tga)
      echo "::error file=$f::a picture is tracked in git (screenshots of a game stay on the developer's PC)"; bad=1 ;;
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

# Artifacts of a real executable are plain JSON, which no extension rule sees. A JSON
# file whose schema is one of the per-build kinds may only live in a fixtures folder,
# where generated test inputs go.
per_build='"schema"[[:space:]]*:[[:space:]]*"sledgehammer\.(address-db|address-package|package-impact|framework-preview|review-set|behavior-review|pilot-answers|offline-run|runtime-table|pack-run|pack-verify|match-builds|watchpoint-observation|structure|struct-diff|object-graph|mcp-object-graph|mcp-struct-diff|reflection-scan|living-world|living-world-code|living-world-carry|library|library-names|library-candidates|library-answers|library-next|library-traces|library-systems|play|learned|rtti-targets|observations|trace|patch-report|ai-session|live-registries|memory-db-report|anchor-queue|library-matches|api-anchors|goals|goal-carry|decompile-receipt|sync-receipt|field-specs|approval-request|approval-decision|replication-attempt|watch-session|experiment|unreal-scan|il2cpp-metadata|autopilot-recon|autopilot-report|autopilot-first-pass|autopilot-run-policy|autopilot-trust|autopilot-goals-at-start|autopilot-fixture-key|autopilot-score|autopilot-play-score|autopilot-plan|autopilot-consent-request|autopilot-consent-answer|autopilot-live-session|autopilot-save-backup|autopilot-read-screen|live-recipe|live-recipe-result|autopilot-harvest|capabilities|capability-answers|trace-freeze|trace-label-review|game)/'
while IFS= read -r -d '' f; do
  [[ -f "$f" ]] || continue
  is_allowed "$f" && continue
  # The schema can follow the rows or wrap across multiple lines.
  if tr '\r\n' '  ' < "$f" | grep -E "$per_build" > /dev/null; then
    case "$f" in
      */tests/fixtures/*|tests/fixtures/*|scripts/fixtures/*) ;;
      *)
        echo "::error file=$f::per-build artifact of an executable outside a fixtures folder"; bad=1 ;;
    esac
  fi
done < <(git ls-files -z -- '*.json' '*.jsonl')

if (( bad == 0 )); then echo "content guard: ok"; fi
exit $bad
