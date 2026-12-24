# Sledgehammer Clean-Room Walkthrough Examples

All examples below use a fictional synthetic single-player game (`MiniRpg.exe`) and fictional framework (`mini-ext`, library `minirpg.core`). Replace paths with your own private local workspace under `.sledgehammer-local/`.

## Example 1: 1-Prompt Offline Autopilot with Goal DAG & Counterevidence

Suppose `MiniRpg.exe` has already been indexed into `.sledgehammer-local/minirpg/project`:

```bash
# 1. Seed a dependency chain: engine.world -> player.entity -> player.health
sledgehammer-discover goals add-custom \
  --project .sledgehammer-local/minirpg/project \
  --goal engine.world \
  --title "Locate global world singleton" \
  --kind data \
  --json

sledgehammer-discover goals add-custom \
  --project .sledgehammer-local/minirpg/project \
  --goal player.entity \
  --title "Locate local player accessor" \
  --kind function \
  --depends-on engine.world \
  --json

sledgehammer-discover goals add-custom \
  --project .sledgehammer-local/minirpg/project \
  --goal player.health \
  --title "Locate player health field offset" \
  --kind field_offset \
  --depends-on player.entity \
  --json

# 2. List only unblocked goals ready for investigation
sledgehammer-discover goals list \
  --project .sledgehammer-local/minirpg/project \
  --ready-only

# 3. Inspect anchors and candidate function writing the world singleton
sledgehammer-discover goals search \
  --project .sledgehammer-local/minirpg/project \
  --query "InitWorldSingleton" \
  --json

sledgehammer-discover goals inspect \
  --project .sledgehammer-local/minirpg/project \
  --exe "/path/to/MiniRpg.exe" \
  --rva 0x10200 \
  --json

# 4. Propose verified Lead on `engine.world` with --auto-sig and concrete --counterevidence
sledgehammer-discover goals propose \
  --project .sledgehammer-local/minirpg/project \
  --goal engine.world \
  --kind data \
  --rva 0x30100 \
  --exe "/path/to/MiniRpg.exe" \
  --auto-sig \
  --evidence-kind static_anchor \
  --source-ref fn:0x00010200 \
  --summary "Global pointer 0x30100 written by InitWorldSingleton (fn:0x00010200) and read by tick callers." \
  --counterevidence "Checked rival .data global 0x30140 written nearby; excluded because only audio init helpers read it." \
  --json

sledgehammer-discover goals verify \
  --project .sledgehammer-local/minirpg/project \
  --exe "/path/to/MiniRpg.exe" \
  --goal engine.world \
  --json

# 5. `player.entity` is now unblocked and its brief exposes `engine.world` RVA under `prerequisites`
sledgehammer-discover goals brief \
  --project .sledgehammer-local/minirpg/project \
  --goal player.entity \
  --json
```

## Example 2: Cached On-Demand `goals decompile` (`structure/2`) Receipt

When `goals inspect` and `goals struct-slice` leave two close function candidates, pull a cached SSA P-Code receipt (targeted `-noanalysis`, zero C output):

```bash
# Cold run invokes local Ghidra headless once and caches under <project>/structure/v2/
sledgehammer-discover goals decompile \
  --project .sledgehammer-local/minirpg/project \
  --exe "/path/to/MiniRpg.exe" \
  --rva 0x10480 \
  --goal player.entity \
  --json

# Warm run returns cache_hit=true and identical receipt_sha256 without invoking Ghidra
sledgehammer-discover goals decompile \
  --project .sledgehammer-local/minirpg/project \
  --exe "/path/to/MiniRpg.exe" \
  --rva 0x10480 \
  --redact \
  --json
```

If `--goal player.entity` succeeds (`status == "ok"`) and `0x10480` is `player.entity`'s candidate (or the function holding its field-offset candidate), Sledgehammer attaches a static `ghidra_pcode` citation (`structure_v2:0x00010480`) to `player.entity` without changing its lifecycle state. A decompile of any other function attaches nothing.

## Example 3: Human Approval Gate & Two-Stage Framework Sync (`package-sync-v1`)

After the human maintainer reviews the verified `Lead` evidence:

```bash
# 1. Maintainer explicitly approves verified goals
sledgehammer-discover goals approve \
  --project .sledgehammer-local/minirpg/project \
  --exe "/path/to/MiniRpg.exe" \
  --goal engine.world \
  --reason "Verified unique RIP-relative pattern and singleton writer callers" \
  --json

# 2. Stage 1 (read-only on linked framework repo): stage package, run checker, save preview.json
sledgehammer-discover goals sync-preview \
  --project .sledgehammer-local/minirpg/project \
  --exe "/path/to/MiniRpg.exe" \
  --framework "/path/to/mini-ext" \
  --checker "/path/to/mini-ext/target/release/mini-checker" \
  --release 1 \
  --json

# 3. Stage 2 (branch-only local commit; never touches main, never runs git push)
sledgehammer-discover goals sync-apply \
  --project .sledgehammer-local/minirpg/project \
  --preview ".sledgehammer-local/minirpg/project/sync-stage/r1-.../preview.json" \
  --json
```

Inspect the new local branch (`git show --stat` inside `/path/to/mini-ext`) before opening a PR manually.

## Example 4: Windows PowerShell Safe Invocation (Zero Quote Mangling & No UTF-8 BOM)

```powershell
$tool = ".\target\release\sledgehammer-discover.exe"
$project = ".\.sledgehammer-local\minirpg\project"
$exe = "D:\Games\MiniRpg\MiniRpg.exe"

# Install the bundled skill into your workspace for Claude Code, Codex, or Antigravity
& $tool skill install --target agents

# Propose using --auto-sig (never pass raw nested JSON quotes on the PowerShell command line)
& $tool goals propose `
  --project $project `
  --goal engine.world `
  --kind data `
  --rva 0x30100 `
  --exe $exe `
  --auto-sig `
  --evidence-kind static_anchor `
  --source-ref fn:0x00010200 `
  --summary "Singleton pointer written by InitWorldSingleton." `
  --counterevidence "Checked sibling .data global 0x30140; only audio init helpers read it." `
  --json

# If you ever write a signature file for --sig-file in PowerShell, write UTF-8 WITHOUT BOM:
$sigJson = '{"kind":"string_ref","string":"InitWorldSingleton"}'
[System.IO.File]::WriteAllText(
  "$PWD\.sledgehammer-local\sig.json",
  $sigJson,
  [System.Text.UTF8Encoding]::new($false)
)
```

## Example 5: Self-Replication Judge, Guided Watchpoints & Day-1 `field_offset` Sync

```bash
# 1. Narrow a live gameplay value, arm a hardware watchpoint, and promote FieldInsn + field_spec
sledgehammer-discover goals watch scan \
  --project .sledgehammer-local/minirpg/project \
  --exe "/path/to/MiniRpg.exe" \
  --mode first --type f32 --value 100 --json

sledgehammer-discover goals watch arm \
  --project .sledgehammer-local/minirpg/project \
  --exe "/path/to/MiniRpg.exe" \
  --address 0x200001130 --type f32 --kind write --json

# After taking damage in-game, read hits and promote (marks ObservedLive + auto-slices sibling fields)
sledgehammer-discover goals watch hits \
  --project .sledgehammer-local/minirpg/project \
  --exe "/path/to/MiniRpg.exe" --json

sledgehammer-discover goals watch promote \
  --project .sledgehammer-local/minirpg/project \
  --exe "/path/to/MiniRpg.exe" \
  --goal player.health \
  --insn-rva 0x10204 \
  --owner PlayerCharacter \
  --value-type f32 \
  --json

# Or, with a save that was edited to hold known numbers: one command, then buy something in the game
sledgehammer-discover goals watch marked \
  --project .sledgehammer-local/minirpg/project \
  --exe "/path/to/MiniRpg.exe" \
  --mark gold=743119 --mark arrows=8231 \
  --goal gold=player.gold

# 2. Check the 4-stage judge and submit to Desktop's live Approval Inbox
sledgehammer-discover goals judge \
  --project .sledgehammer-local/minirpg/project \
  --goal player.health --json

sledgehammer-discover goals approval-request \
  --project .sledgehammer-local/minirpg/project \
  --goal player.health \
  --summary "Watchpoint-confirmed f32 health field at PlayerCharacter+0x130 with unique FieldInsn." \
  --json

# 3. Wait for individual review in Desktop. A watchpoint alone cannot qualify for --all-clear.
sledgehammer-discover goals approvals \
  --project .sledgehammer-local/minirpg/project \
  --wait --timeout-secs 600 --json
```
