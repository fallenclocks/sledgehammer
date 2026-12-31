# Sledgehammer Desktop

Desktop is a developer-only workspace for local discovery projects. Browsing is read-only. Only **Start offline run** creates or updates a project. It runs without a game, network connection, model or framework checkout. Players do not need it. Keep project paths, reports, screenshots of private data and command output local.

## Start on Windows

Use the workspace Rust toolchain and the Visual Studio C++ build tools. Run these commands from the repository root.

```powershell
# The Desktop is a workspace of its own (its own Cargo.lock), so `-p` does not reach it.
cargo build --locked --release --manifest-path crates/sledgehammer-desktop/Cargo.toml --target-dir target
$app = '.\target\release\sledgehammer-desktop.exe'
& $app
& $app --demo library --maintainer
& $app --project 'D:\Research\Project'
```

The executable can live in a separate developer tools directory. Keep the previous executable until you have tried the new one. Close the window and restore the previous executable to roll back. Desktop does not migrate project data. The native renderer needs OpenGL support. Linux builds include X11 and Wayland support.

**Ledger lab** shows an illustrative held-out comparison. The first candidate appears in six deposits and none of 24 controls. The rival appears in all 30 trials. No typed observations establish a native call. **Library example** shows two game patches and a separate library update. Choose **Re-review C** to see how fresh independent review restores writing in release D on unchanged game build C. Release C still holds the writer. Package IDs 75, 90 and 91 map to three game-specific string keys in the framework table. Both examples are built in and independent of any local project.

## Open from Home

Choose **Open existing…** (Ctrl+O), paste a path or browse, or drop the item into Desktop. Opening an input lets you review it before any offline run.

| What you have | What to open | What happens |
| --- | --- | --- |
| Saved work | Project folder or its `project.json` | Read the active revision without indexing again |
| Framework checkout | `sledgehammer.toml` or the folder containing it | Review setup, choose a profile if prompted, then select the installed game file |
| Game with a registered profile | Game executable or the folder containing it | Match by filename and let you choose between profiles when necessary |
| Other title | Game installation folder, executable or Custom project | A folder or file opens setup with **Selected EXE only**. Custom project starts with the full folder |

Drop a game installation folder to look for a compatible x64 executable. Desktop checks game layouts such as Unreal Shipping and Unity and skips likely helpers. If several games look plausible, open the intended executable directly. Review the selection and destination before choosing **Start offline run**. For a nested executable, the entire dropped folder stays protected from project output and defines the scope of **Full folder**. Opening a folder does not launch the game or start a run.

These copy actions appear only for an unregistered game folder with an automatically selected executable. Registered games keep their profile setup. **Copy AI prompt** requires Discover and Autopilot beside Desktop and supplies instructions for a terminal assistant. **Copy MCP config** only needs the MCP executable beside Desktop and supplies a stdio server entry. By default both stay redacted; tick **Include local strings & RTTI (--local-context)** to opt into local dev context (`--local-context`, exposing strings, RTTI names, registry names, `decompile_target`, and `plan_live_check`). Both include private local paths. Review them before sharing. Running either starts or reopens the same separate offline project under the Desktop Projects folder in `games`. Copying alone does not launch or install anything.

### Does a framework need project.json?

No. Sledgehammer creates a private `project.json` in your output folder during indexing. It points to a saved revision. Keep it with the rest of that project and out of framework repositories.

For setup, choose **Open framework…** or drop the repository's [`sledgehammer.toml`](FRAMEWORKS.md) into Desktop. The manifest tells Desktop which metadata to load. The two example checkouts supply their own files.

- RAGE-EXT uses `run-directions/rdr2-story.json` and `engine-packs/rage.json`.
- Fable-EXT uses `run-directions/fable.json` and `engine-packs/forzatech.json`.

Desktop ignores an unrelated `project.json` when opening the framework folder. Leave it in place. Opening a checkout once does not register it permanently. For Home cards, install a [profile bundle](WORKBENCH.md#optional-local-profiles) or set [`SLEDGEHAMMER_FRAMEWORKS`](FRAMEWORKS.md#show-profiles-on-home) before launching Desktop. Press **F5** on Home to refresh the cards. A base build with no registered frameworks still supports **Open framework…** and **Custom project**.

### Check a Story Mode project

1. With the RAGE-EXT profile installed, find **Red Dead Redemption 2** on **Home**. Choose **Open project** if available and skip to step 4. Otherwise choose **Set up RAGE-EXT · Story Mode**.
2. Close the game and select `RDR2.exe`. Skip the launcher `PlayRDR2.exe`. Review the Story Mode directions and the RAGE engine pack under **Framework files**. For disk-only indexing without metadata choose **Custom project**.
3. Review the private destination under `%LOCALAPPDATA%\Sledgehammer\Projects\rdr2-story`. Use a new folder when the game build changes. Choose **Start offline run**, wait for a complete report and choose **Open published project**.
4. Choose **RAGE-EXT check**, select the same `RDR2.exe` and choose **Check RAGE-EXT**. The trusted bundle must include `checkers/rage-ext.exe` and `profiles/rage-ext/sledgehammer.toml` with its declared metadata.

The checker compares the executable digest, project revision, report and profile files. The ledger replay is simulated. A match establishes offline consistency only. This workflow writes outside the installation and starts neither game nor model. Story Mode only.

For Fable, choose **Set up Fable-EXT** or drop the Fable-EXT source folder. You can review the provisional setup now. Confirm the actual executable name before running. The current profile expects `Fable.exe`.

If you see **os error 2**, check which path is missing. Open the folder containing `project.json` for saved work. For a new run select the actual installed executable. For a missing checker or profile extract the entire trusted profile bundle into a fresh directory and verify it.

From an extracted profile bundle, replace the sample paths with your own.

```powershell
.\sledgehammer-desktop.exe --smoke --profiles
.\sledgehammer-desktop.exe --smoke --inspect .\profiles\rage-ext\sledgehammer.toml
.\sledgehammer-desktop.exe --preset rdr2-story
.\sledgehammer-desktop.exe --smoke --inspect 'D:\Research\Story\project.json'
.\sledgehammer-desktop.exe --smoke --project 'D:\Research\Story' --framework-check 'D:\Games\RDR2\RDR2.exe'
.\checkers\rage-ext.exe check --game 'D:\Games\RDR2\RDR2.exe' --project 'D:\Research\Story' --framework .\profiles\rage-ext --json
```

Preset names come from the registered profile IDs. `custom` always works. Add `--smoke` to inspect setup without opening a window. Scripts for the older build should replace `--rage-check` with `--framework-check` and `--demo fable` with `--demo library`.

## Try the portable patch example

When the executable has an adjacent `example` folder containing `requirements.json`, select **Patch example** under **Examples**. Desktop opens release C, where reading works and writing is held. Choose A, B, C or D to compare the generated unsigned packages. D restores writing on game build C. **Reload** or **F5** reads the files again.

This separate read-only preview uses the bundled project, requirements, package, exact parent and optional framework summary. Invalid inputs produce an error. It never replaces the open project or supplies a writer destination. The built-in illustrations remain available without the folder. To check the adjacent example headlessly, run `sledgehammer-desktop --smoke --patch-example D` without any other inputs.

## Create or update a project

1. Choose **Project setup**. For a guided profile, select the installed executable. **Selected EXE only** is the default. **Full folder** inventories all files under the executable’s parent folder and indexes other modules. In **Custom project**, you can choose the input folder directly. Choose a separate private project folder outside the input folder. On Windows use **Browse** for existing folders and files. You can paste a new destination path and review it before starting. The panel remembers the form while the app stays open.
2. For an existing project, confirm the destination and select **Resume** explicitly. In **Custom project**, **Use open project as destination** switches to the currently open folder. Select the executable when there are multiple candidates. Desktop reads it as data and never starts it.
3. **Optional In-Memory Harvest (Step 1):** When Desktop detects packed or unreadable code on disk (`code_on_disk` reports `readable_on_disk == false`), Step 1 highlights the opaque percentage and unwind count and expands **04 In-Memory Harvest (Optional)** with a safe **"Copy single-boot harvest command"** helper (`.\scripts\live-session.ps1 -Exe '...' -HarvestOnly`) and file pickers for `harvest.json` and `live-registries.json`. Engine-pack hazards across both any selected pack and all known packs are checked automatically: titles declaring `refuse_all` or `refuse_discovery_probes` (or unlisted titles of a recognizing pack) hide the harvest helper and block harvest inputs while leaving offline disk-only runs available. When a hybrid project opens in Step 2 (**Analyze**), Desktop displays a `"Hybrid (disk + harvest)"` badge, live registry counts, and any pack hazard notices; disk-only projects with low disk coverage offer a direct **"Attach in-memory harvest in Step 1"** shortcut unless probes are refused.
4. Expand **Advanced inputs** for observations, recordings, a training differential plan, held-out comparison, paired selection and review, or a baseline project. Plans require recordings. Directions and engine packs are validated and fingerprinted only. **Resume** without the original **Recordings folder** publishes a disk-only report. The previous snapshot remains available.
5. Choose **Start offline run**. Progress comes from the shared workflow. A stage may have no requested inputs. **Cancel run** and closing the window request cooperative cancellation. Desktop waits for the current operation and the writer lock to finish before exiting. Do not forcibly terminate the process.
6. Choose **Open published project** to inspect the result. A partial report can be published. Check warnings, correct the inputs and select **Resume** to retry. Cancellation or failure before publication preserves the previous report pointer. The disk revision may already have advanced, in which case the viewer marks the earlier report stale.

To try this with the sample generator below, use `target/desktop-sample/a/source` as the input and `target/desktop-sample/a/project` as the destination. Select **Resume**.

## Inspect a project

Open an [offline project](OFFLINE-INDEX.md) with **Ctrl+O** and select the folder containing `project.json` or the file itself. You can also drop either into the window. The header identifies the project, executable and revision. **F5** reopens the saved project at Overview and clears the previous navigation state.

### Pick a starting point

| If you want to… | Open | First action |
| --- | --- | --- |
| Check what loaded | **Overview** | Read the report status. Filter the source inventory by path, status or digest. Select a file to inspect its details. |
| Find out where recorded activity occurred | **Investigations** | Select a location in the queue and read **Next check**. Look for the same activity across recordings. |
| Check what the source records support | **Evidence** | Browse the imported keys, select one and choose **Explain key**. Review the outcome and compare the supporting and conflicting records. |
| Find a function with a known spelling or alias | **Name search** | Use **Exact** for a case-sensitive spelling or **Contains** for part of a name, ignoring case. Choose **Browse all names** to list the index. Select a hit to copy its name or location. |
| Compare two builds | **Build comparison** | Select an earlier project folder and choose **Compare builds**. The open project is the target. |
| Check a previous run | **Saved jobs** | Filter by checkpoint or state. Open **Saved stages and input digests** when available to see which inputs were used. |

**Investigations** lists unnamed locations sampled directly in the main executable. **Leaf** counts direct hits. **Stack** counts appearances on the sampled stack. **Sessions** counts recordings with either kind of hit. **Windows** counts sampling intervals with a leaf hit. A location can appear in several sessions while having direct hits in only one. A high count tells you where to look. It cannot establish what a function does.

For a long queue, try **Multiple sessions** and **Most leaf hits**. To focus on repeated direct activity, switch to **Repeated windows**. These operations cover the entire queue. The first custom view reads the saved investigation pages in the background. For reports above 500,000 locations or 256 MiB of investigation pages, use the original report order. **Reset** restores the original ranking. To inspect one entry, double-click a row or use **Find a location** with a main-executable offset such as `0x1234` or its full build and offset ID. The detail view shows **Next check**, counts, saved cues and direct citations when available. **Back to queue** restores your place.

**Evidence** answers a different question. For example, a recording might show activity while a menu is open. An observation file can link a menu choice to the request it makes, a handler and a reported field change. **Browse keys** lists requests first, followed by other destinations and then function locations. **Copy key** keeps the complete identifier, even when the table shows a short location. The count beside a key covers records that name it directly. **Exact key** follows the relationships. **Function** shows incoming routes, callers, callees and effects for a location in the main executable. **View evidence** opens this lookup from a matching search result or investigation when observations are available. Source records describe possible relationships. They cannot establish that an action ran or that a function is safe to call.

### Apply observations

Recordings can populate Investigations while Evidence stays empty. To add facts, use a matching [observations exchange](OFFLINE-REFERENCE.md#input-contract) from a metadata reader.

1. In **Project setup**, select the same profile and executable build. For a combined file with calls and text catalog references, choose **Full folder** so Desktop can inventory the referenced catalogs. For calls only within the main executable, keep **Selected EXE only**.
2. When changing scope, choose a fresh private project folder and leave **Resume** off. Changing scope clears **Resume**. To update an existing project with the same scope, confirm the destination and explicitly select **Resume**.
3. Under **Advanced inputs**, reselect the exchange in **Observations** and keep the original **Recordings folder** selected. Omitting the recordings publishes a disk-only report. Choose **Start offline run**, then **Open published project**.
4. In **Evidence**, choose **Browse keys** and filter by **Functions** or **Text**. Select a key and choose **Explain key**. For a main executable function, use **Look up function** to inspect callers, callees and effects.

### Navigate the results

Use **Ctrl+F** to focus the current search or filter and **Enter** to apply it. Select a row to see its details. Use **Up** and **Down** while a row has focus. **Alt+Left** returns from a location or evidence lookup. For long lists, choose a row count of 8, 12 or 16 where available, or enter a one-based page number and press **Enter**. Evidence lookups use **Previous** and **Next** because their page tokens belong to that exact query. Local file reviews use eight rows per page.

You can switch between project tabs and return to a search or queue. File reviews and local checks require a new submission before they run again. If a page fails to load, check the error before retrying. A result from the last successful request may still be displayed. Reload if a report, ledger or file changed. Long values can be shortened in the viewer. Use the original report or Discovery CLI for full records.

**Manifest verified** means the saved report manifest matches its expected digest, build and revision. Desktop checks individual pages as you open them. If a report changes while you browse, Desktop returns to Overview without rerunning a helper. A partial report may have missing inputs. Verification cannot establish authorship. Build comparisons use up to 5,000 functions and 5,000 fields, check both revisions while paging and never carry approvals forward. A running job in the saved ledger may have been interrupted. Use **Project setup** for a refresh.

### Try a project with recordings and evidence

Build the **Fictional Quest Lab** sample from the workspace root. Choose a new folder. The generator creates a saved project with invented data and removes its temporary inputs. The example works without an installed game, profile or assistant.

```powershell
cargo run --locked -p sledgehammer-discover --example desktop-tour -- "target/Fictional Quest Lab"
& $app --project "target/Fictional Quest Lab"
```

If you already have the sample folder, open it with **Ctrl+O**. Try these three tasks.

1. In **Investigations**, choose **Multiple sessions** and **Most leaf hits**. Sixteen of the 32 locations appear in both recordings. Find `0x1000` and read **How to check**. Choose **View evidence** to see the incoming route. Use **Alt+Left**, then **Back to queue**, to return to the same filtered list.
2. In **Evidence**, choose **Browse keys**. Filter for `choice.open_map`, select the row and choose **Explain key**. Three records lead to a handler at `0x1000`. They leave its effect unknown. Go back to **Browse keys** and try `choice.open_help`. The request is present, but the route is missing.
3. In **Name search**, use **Exact** to find `MenuOpen`. Switch to **Contains** and search for `Menu` to get four results. **Clear** resets the list and keeps your search mode.

Keep the sample separate from real projects. It contains no original game files for a new run.

## Live HITL Approval Inbox (Step 3 Goals Board)

When an external coding agent runs `sledgehammer-discover goals` or `sledgehammer-mcp --goals-project` against the open project, Sledgehammer's deterministic 4-stage self-replication judge filters requests before writing to `<project>/approvals/requests.jsonl`:

- **Needs Your Decision (`K`):** Expanded cards at the top of Step 3 (**Goals Board**) — and the only items counted in the `3. Goals Board (K)` stepper badge — for goals that remain ambiguous after autonomous self-replication or require reopening a hold. Each card shows what the AI already tried (`approvals/replications.jsonl`), rival options, and plain-English testing suggestions, with 1-click **Approve**, **Hold**, **Ask AI to Check Live**, **Reject**, and **Jump to Goal** actions.
- **Clear & Ready (`N`):** Collapsed into a single quiet bar (**"Approve All N Clear"**) for goals verified on the exact build with zero conflicts and a tool-checked, frozen action differential confirmed on held-out trials after [owner review of the recordings and labels](DIFFERENTIAL.md#owner-review-for-a-goal) for the current revision, goal and target.

Every piece of evidence and every logged replication says who checked it (`attested_by`): `tool:<name>@<version>` when the code that ran the check wrote it, `agent:<name>` for an AI's claim, and `person:<label>` for a person's word. Automatic high confidence, batch eligibility and model approval require a tool-checked action differential bound to the current project revision, exact build, goal and target. A registry or pack match, one watchpoint, signatures, repeated structural checks and unbound or historical experiments cannot establish behavior. A person may review a lead individually. Replications that an agent or a person logged appear as context, with their label, under **What the AI already tried**. Records written before this label existed are read by their shape: only the shapes that tool code wrote count. A **Meaning only claimed** marker flags a request when tool checks found the address but no tool-checked semantic road supports what the goal means.

Desktop watches `<project>/approvals/` automatically in the background (~1 s metadata poll). Approving any item always re-verifies every signature against the selected executable before writing `goals.json` and appending the signed decision to `<project>/approvals/decisions.jsonl` (unblocking waiting agents immediately). A request approves only what it was queued for: when the goal's address, function, contract, field type or hook choice has changed since, the approval is refused and the goal has to be queued again. Agents can never approve goals themselves. The one exception is an Autopilot run's lead model, through `approve_goal` under the run's policy (see [the approvals guide](AUTOPILOT-APPROVALS.md)); the inbox marks its approvals with the model's label, and on hover shows its flags and its notes.

## Autopilot

Stop confirmation applies only to the displayed run. Changing runs clears it. Desktop refuses linked run folders and reports an error if more than 2,000 entries prevent it from identifying the newest session or recipe. A busy consent lock, an invalid request or a conflicting answer prevents publication. Wait for a refresh and inspect the request again.

When the project has an `autopilot/runs/` folder (an [Autopilot](AUTOPILOT.md) run has been started in it), **Autopilot** appears in the rail under **Overview**, and in the guided flow under **INSPECTOR**. It shows one run at a time: the newest, or any other from the run picker. Desktop only reads the run's files and writes the `pause` and `stop` flags and the consent answer. It shares `consent.lock` with the CLI. It never starts a game and never sends a game input.

| Card | What it shows |
| --- | --- |
| Consent (top of the view, only while a request exists) | The game, the kind of request, the launch conditions, what the request rests on, the time left, and the model's reason, labelled **The model's reason** because the words are the model's, not Sledgehammer's. **Yes, launch &lt;game&gt;** (or **Yes, attach to &lt;game&gt;** for a running game) and **No** each write `consent-answer.json` once, naming the request, `person:owner` and the time. A request that has lapsed shows as expired, with no buttons, and is never answered. An answered request shows its answer. Files that cannot be read show an error and no buttons. Desktop checks the current run and request again before recording an answer. In a terminal, inspect the request ID in the same run's `consent-request.json`, then use `sledgehammer-autopilot consent --run <run-id> --request <id> --yes` or substitute `--no`. |
| Run | Status and stage in words, why the run paused or stopped, start and end times (UTC), spend so far against the cap from the run's `mission.toml` (`$1.23 of $20.00`, or `$1.23, no cap`), and **Pause**, **Resume** and **Stop**. **Stop** asks once (**Stop this run for good?**) and is final: a stopped run is never resumed. |
| Now | The newest 12 journal lines: stage, step, tool, goal, status and the writer's note. It follows the journal as it grows. |
| Goals by state | Counts from the project's goal catalog, and the change since the run started when the run kept `goals-at-start.json`. |
| Live session | The newest live session: kind, launcher, consent basis and who answered, start, whether the link is up, the end reason (a crash in warning colour), the newest recipe result and the newest picture the session's self-test wrote. The picture is read from the run folder, shrunk to fit and shown; it never leaves the PC through Desktop. |
| The model's approvals | The run's model approvals from the approval queue, marked as the inbox marks them, with a button that opens the approvals inbox, and (when the run has ended) the run report's approvals: goal, tier, flags, what the model believed, the rivals it ruled out, its reason, and how many roads a tool checked against how many were only asserted. |

While a consent request is open, **Overview** and the guided workspace show a line, **Autopilot asks to launch &lt;game&gt;** or **Autopilot asks to attach to &lt;game&gt;**, with a **Review** button. Desktop reads the run folder once a second while the view is open and every 5 seconds otherwise, checking file metadata before it parses anything; every read is bounded (state and session files 64 KiB, a picture 8 MiB). A file that is missing shows as not there yet; a file that cannot be parsed shows an error line.

## Reproduce offline

The separate sample generator creates two synthetic disk projects under a **new** folder. It writes generated input files and reports there. Use the generated source and project folders to try an explicit resume.

```powershell
cargo run --locked --manifest-path crates/sledgehammer-desktop/Cargo.toml --target-dir target --example desktop-sample -- target/desktop-sample
$base = 'target/desktop-sample/a/project'
$current = 'target/desktop-sample/b/project'
& $app --project $current --smoke --baseline $base
& $app --project $current --smoke --jobs
& $app --project $current --smoke --evidence deposit
& $app --project $current --smoke --search deposit
& $app --smoke --demo ledger
& $app --demo library --maintainer --screenshot target/library-preview.png
cargo test --locked --manifest-path crates/sledgehammer-desktop/Cargo.toml --target-dir target
```

`--smoke` renders an example headlessly or returns one private JSON page for a project. It exits unsuccessfully on an invalid report, a failed query or a damaged project. For a recording-backed project use `sledgehammer-desktop --smoke --project DIR --investigate --page N` (first page 1) or `sledgehammer-desktop --smoke --project DIR --investigate --location KEY` for an exact match. `--screenshot` opens a native example, writes a new PNG and exits. It refuses project input and never overwrites a file.

The project reader is in `src/data.rs`. The explicit offline worker in `src/runner.rs` uses the same single-writer pipeline as Discovery. No assistant connection or live session starts automatically.


## Optional local previews

Open a project first. Choose **Check package**, **Read diagnostics** or **Open review** to load the selected inputs in the background. Editing an input hides the previous results. Keep all paths, generated configurations and output on your machine.

**Compatibility** checks an [address package](ADDRESS-PACKAGES.md) containing `manifest.json` and `table.shrt` against the active build and the library named in the requirements JSON. By default this is an unsigned local integrity preview. Expand **Publisher verification** to check a signature. Obtain a trusted Ed25519 public key independently from the publisher. Enter its 64 hex characters and select the detached 64-byte signature file. Optionally supply an inclusive minimum release and the previous package directory. Any verification input requires a valid signature. A missing or invalid signature stops the preview. The selected parent must match the signed parent digest. Keep your trusted minimum release and parent outside the package. CLI equivalents are `--publisher-key HEX --signature FILE --minimum-release N`. The feature count covers the whole request. Expand **Filter and related files** to narrow the rows by feature, stable key or numeric ID. Required failures withhold the feature. An optional failure leaves other dependencies usable. Supply the exact parent package to compare values, statuses and contract revisions. The same parent checks as the CLI reject a different digest, a nonconsecutive release, reused identities and incompatible contracts. Address reuse is reported for addresses only. Field offsets are compared separately. Package flags require a package query and cannot be combined with another view.

**Framework preview** is an optional Compatibility input. Select a saved `sledgehammer.framework-preview/1` JSON file or add `--framework-report FILE` to a package smoke query. Fable-EXT does not write this file yet: its checker is `fablex sync-preview`, which Desktop runs during a sync and which prints a `sledgehammer.sync-preview/1` summary instead. Desktop checks the summary against the exact manifest bytes, library, release, build, entry kinds and holds. A hold requires reader 2. A retired key can remain in the Fable-EXT table only as held. Unused reservations may have no framework declaration. Inspect a dependency’s details for its declaration and compare the displayed candidate SHA-256 independently with the candidate file. The summary is advisory and unauthenticated, even when the package signature is valid. Desktop never invokes the framework or changes feature decisions based on the summary.

**Framework diagnostics** reads a saved version 1 doctor report, such as the output of `fablex doctor --json`. A profile can enable this view with `diagnostics = "doctor-v1"`. Desktop checks status counts and shows original codes and suggested repairs. Reports may include private path and log details. The format does not bind diagnostics to an executable digest. Desktop never runs the repair steps.

**Patch evidence** reads a saved `sledgehammer.behavior-review/1` queue. The new build must match the project. The viewer checks each row’s two build references and displays trial counts and the proposed disposition. These are imported claims. The viewer does not repeat experiments or grant approval.

**Assistant setup** requires a matching trusted `sledgehammer-mcp` beside Desktop. Enable **Show tool activity in Desktop** and choose **Run local check** to test the helper on this project without a client or provider. A successful check appears as a completed local session.

Select the **MCP** status in the sidebar to check tool activity without leaving an investigation. Choose **Close** or press **Esc** to return to your page. Choose **Assistant setup** for configuration.

For Codex, Claude or Antigravity, **Preview configuration** prints a private pinned snippet. A preview cannot confirm a client connection. To see calls from an existing client, regenerate its snippet with activity enabled, review and apply it yourself, then restart the client or reload Antigravity with `/mcp`. Desktop groups idle sessions without calls by client and keeps completed checks visible. Desktop leaves client settings alone. [Activity and privacy](AI-ASSISTANTS.md#desktop-activity) explains what stays local and what a client may share.

```powershell
cargo build --locked --release -p sledgehammer-mcp
& $app --smoke --project $current --assistant codex
& $app --smoke --project $current --doctor .\doctor.json
& $app --smoke --project .\v2\project --behavior .\review-queue.json
& $app --smoke --project .\C\project --package .\C\package --requirements .\numeric.json --parent .\B\package --filter health
```

The last three examples require separately generated inputs. The sample generator above creates only disk projects.

## Keyboard and display checks

The Desktop tests use in-process egui input and the AccessKit tree at 840 × 540 logical points with 1× and 2× scaling. They check the demo and role controls, scrolling to the anchor explanation, Ctrl+O focus and field labeling, Tab navigation, Enter on Cancel and Escape. These tests do not exercise a native screen reader, the operating system’s file picker, monitor changes or physical display scaling.
