// Local classic scripts work on file: without a server or relaxed browser settings.
// Game-derived labels, keys and details are always inserted as text.
(() => {
  "use strict";
  const base = new URL(".", document.currentScript.src);
  const m = window.manifest;
  const $ = id => document.getElementById(id);
  const dialog = document.querySelector("dialog");
  const fmt = value => value == null ? "Unavailable" : value.toLocaleString("en-US");
  const title = text => text.replaceAll("_", " ").replace(/^./, c => c.toUpperCase());
  const moduleName = id => m.modules[id] || id || "Project";
  const time = ms => ms < 1000 ? fmt(ms) + " ms" : (ms / 1000).toFixed(2) + " s";
  const size = n => fmt(n) + " bytes";
  const tags = s => s.split(" ").filter(Boolean);
  // Lead with the selected EXE's disk candidates even when a library was
  // indexed first. Keep original ordering inside each group.
  const priority = p => Number(p.module !== m.build) * 4
    + Number(p.kind !== "function") * 2 + Number(p.source !== "disk");
  m.pages.sort((a, b) => priority(a) - priority(b));

  function add(parent, tag, text, cls) {
    const el = document.createElement(tag);
    if (text != null) el.textContent = text;
    if (cls) el.className = cls;
    parent.append(el);
    return el;
  }

  function button(parent, label, action) {
    const b = add(parent, "button", label);
    b.onclick = action;
    return b;
  }

  function facts(parent, fields) {
    const list = add(parent, "dl");
    for (const [key, value] of Object.entries(fields)) {
      add(list, "dt", title(key));
      const cell = add(list, "dd");
      if (value != null && typeof value === "object") {
        const json = JSON.stringify(value, null, 2);
        const target = json.length > 2200 ? add(cell, "details") : cell;
        if (target !== cell) add(target, "summary", "Expand " + key.replaceAll("_", " "));
        add(target, "pre", json);
      } else {
        cell.textContent = fmt(value);
      }
    }
  }

  function shortcuts(parent, kinds) {
    const bar = add(parent, "div", null, "actions");
    for (const kind of kinds) {
      if (m.kinds[kind]) button(bar, title(kind) + " · " + fmt(m.kinds[kind]), () => browse({kind}));
    }
  }

  function moduleTable(panel) {
    add(panel, "h3", "Indexed modules");
    const table = add(add(panel, "div", null, "scroll"), "table");
    const head = add(add(table, "thead"), "tr");
    const kinds = ["function", "class", "registration", "string", "call", "global"];
    for (const name of ["Module on disk", "Candidates", "Classes", "Registrations", "Strings", "Calls", "Globals"]) {
      add(head, "th", name);
    }
    const body = add(table, "tbody");
    const counts = new Map();
    for (const page of m.pages) {
      if (page.source !== "disk" || !page.module) continue;
      if (!counts.has(page.module)) counts.set(page.module, {});
      const totals = counts.get(page.module);
      totals[page.kind] = (totals[page.kind] || 0) + page.count;
    }
    for (const [module, totals] of counts) {
      const row = add(body, "tr");
      const name = moduleName(module) + (module === m.build ? " · Main" : "");
      button(add(row, "td"), name, () => browse({module, source: "disk"})).title = module;
      for (const kind of kinds) add(row, "td", fmt(totals[kind] || 0));
    }
  }

  function overview() {
    const run = m.run, disk = run.index;
    $("name").textContent = m.modules[m.build] || "Main executable unavailable";
    $("mode").textContent = m.mode;
    $("outcome").textContent = run.partial ? "Partial" : "Complete";
    $("outcome").classList.toggle("partial", run.partial);
    $("identity").textContent = "Build " + m.build.slice(0, 16) + " · Revision " + m.revision.slice(0, 16)
      + " · " + time(run.elapsed_ms + m.import_ms + m.report_ms) + " total";
    if (m.warning) {
      $("warning").textContent = m.warning;
      $("warning").hidden = false;
    }
    const metrics = {
      "Files examined": disk.examined, "Disk candidates · all modules": disk.functions,
      "Sampled locations · main EXE": m.coverage?.sampled, "Catalog records": m.total,
    };
    for (const [label, value] of Object.entries(metrics)) {
      const cell = add($("metrics"), "div", null, "metric");
      add(cell, "strong", fmt(value));
      add(cell, "span", label);
    }
    const panel = $("run");
    add(panel, "h2", "Run details");
    add(panel, "p", "Disk counts cover all indexed modules. Candidate starts may be unnamed or uncertain. Supported metadata readers determine which files can contribute evidence.");
    const files = add(panel, "div", null, "actions");
    add(files, "a", "Counts-only summary").href = new URL("counts.json", base);
    add(files, "a", "Private manifest").href = new URL("manifest.json", base);
    facts(panel, {
      "Main executable": moduleName(m.build), "Build SHA-256": m.build,
      Revision: m.revision, "Recording import": m.import?.import_sha256,
      "Saved evidence": m.saved || "None reported", "Disk pass": time(run.elapsed_ms),
      "Recording import time": time(m.import_ms), "Report generation": time(m.report_ms),
      "Report data": size(m.bytes),
      ...(m.project_bytes != null ? {"Indexed module objects": size(m.project_bytes)} : {}),
      Resumed: run.resumed, Deferred: run.deferred.join(", ") || "None",
    });
    add(panel, "h3", "Disk inventory");
    facts(panel, disk);
    moduleTable(panel);
    add(panel, "h3", "Skipped and failed work");
    if (Object.keys(m.reasons).length) facts(panel, m.reasons);
    else add(panel, "p", "No issues reported.");
    if (run.trace_skipped) add(panel, "p", run.trace_skipped);
    if (m.import) facts(panel, {sessions: m.import.sessions, harvests: m.import.harvests, skipped: m.import.skipped});
    add(panel, "h3", "Analysis limits");
    for (const reason of m.limits) add(panel, "p", reason);
    add(panel, "h3", "All record types");
    shortcuts(panel, Object.keys(m.kinds).sort());
  }

  function recordingCoverage() {
    const panel = $("coverage"), c = m.coverage;
    add(panel, "h2", "Recording coverage");
    add(panel, "p", "Main executable only. Every location is counted once per set. Leaf counts describe the sampled instruction’s owner. Whole-stack counts include callers.");
    shortcuts(panel, ["session", "harvest", "window", "event", "sample", "moment", "group", "skipped"]);
    if (m.kinds.session) add(panel, "div").id = "sessions";
    if (!c) {
      add(panel, "p", "Coverage unavailable. The selected executable has no disk index. Check Run details for skipped or failed work.", "notice");
      return;
    }
    if (c.sampled == null) add(panel, "p", "Sampled activity unavailable. No complete windows from a verified trace for this build were included.", "notice");
    if (c.harvest == null) add(panel, "p", "Harvest unavailable. No matching harvest was included.", "notice");
    facts(panel, {
      "Disk candidates": c.disk, "Harvest locations": c.harvest, "Verified sessions": m.import ? c.verified_sessions : null,
      "Complete windows": c.windows, Samples: c.samples, "Whole stack": c.stack, Leaf: c.leaf,
      "Sampled union": c.sampled, "Union of available sources": c.union,
    });
    if (Object.keys(c.overlap || {}).length) {
      add(panel, "h3", "Locations by source combination");
      add(panel, "p", "Each location appears in one group across the available sources.");
      const bar = add(panel, "div", null, "actions");
      for (const [status, count] of Object.entries(c.overlap)) {
        const tag = status === "disk-only" && !m.statuses.includes(status) ? "disk" : status;
        const b = button(bar, title(status) + " · " + fmt(count),
          () => browse({kind: "function", module: m.build, status: tag}));
        b.disabled = !count || !m.statuses.includes(tag);
      }
    }
    if (c.sampled == null) return;
    if (c.leaf == null) add(panel, "p", "Leaf activity unavailable. The included sessions contain no separate leaf counts.", "notice");
    add(panel, "h3", "Context for sampled locations");
    add(panel, "p", "A location can have several kinds of evidence. “Any” counts it once. Open a session to separate paired evidence from other same-build context.");
    const table = add(add(panel, "div", null, "scroll"), "table");
    const labels = ["Measurement", "Locations", "Registration", "String", "Call", "Global", "Any"];
    const head = add(add(table, "thead"), "tr");
    for (const name of labels) add(head, "th", name);
    const body = add(table, "tbody");
    for (const key of ["stack", "leaf"]) {
      const row = add(body, "tr");
      add(row, "td", key === "stack" ? "Whole stack" : "Leaf");
      for (const field of labels.slice(1)) add(row, "td", fmt(c.context[key]?.[field.toLowerCase()]));
    }
    add(panel, "h3", "Detected changes");
    add(panel, "p", "Timing and repetition can suggest moments to inspect. They do not identify an action or prove a change in game state.");
    facts(panel, {"Large transitions": c.transitions, "Detailed changes": c.changes, Groups: c.groups,
      "Singleton groups": c.singletons, "Sessions excluded from grouping": c.sessions_excluded_from_groups});
    const bar = add(panel, "div", null, "actions");
    if (c.transitions) button(bar, "Inspect transitions", () => browse({kind: "moment", status: "transition"}));
    if (c.changes) button(bar, "Inspect changes", () => browse({kind: "moment", status: "change"}));
  }

  async function sessions(panel) {
    add(panel, "h3", "Recorded sessions");
    const bar = add(panel, "div", null, "actions");
    if (m.kinds.session > 6) button(bar, "Browse all " + fmt(m.kinds.session), () => browse({kind: "session"}));
    try {
      let shown = 0;
      for (const page of m.pages.filter(page => page.kind === "session")) {
        for (const row of await load(page)) {
          const item = add(panel, "div", null, "session");
          button(item, row.label, () => inspect(row));
          const c = (row.detail.session || row.detail).coverage;
          add(item, "p", [title(row.status), fmt(c.windows) + " complete windows",
            fmt(c.gaps) + " gaps", c.record_end ? "End marker present" : "End marker absent",
            c.truncated ? "Damaged tail" : "No truncated record"].join(" · "));
          if (row.detail.session) {
            add(item, "p", [fmt(row.detail.samples) + " samples",
              "Whole stack · " + fmt(row.detail.combined_context.stack?.locations),
              "Leaf · " + fmt(row.detail.combined_context.leaf?.locations),
              "Transitions · " + fmt(row.detail.transitions)].join("   /   "));
            const actions = add(item, "div", null, "actions");
            for (const kind of ["window", "sample", "moment"]) {
              button(actions, "Browse " + kind + "s", () => browse({kind, query: row.detail.session.trace_sha256}));
            }
          }
          if (++shown === 6) return;
        }
      }
    } catch (error) {
      add(panel, "p", error.message, "notice");
    }
  }

  function investigations() {
    const q = m.investigation;
    if (!q) return;
    $("research-tab").hidden = false;
    const panel = $("research");
    add(panel, "h2", "Investigations");
    add(panel, "p", "Each location appeared at the top of a sampled stack and has no existing name or hash placeholder. Its purpose remains unverified.");
    facts(panel, {"Unnamed leaf locations": q.total, "With a direct cue": q.eligible,
      "With typed observations": q.typed, "Sessions with leaf counts": q.leaf_sessions});
    const bar = add(panel, "div", null, "actions");
    if (q.eligible) button(bar, "Inspect direct evidence", () => browse({kind:"investigation", status:"candidate"}));
    if (q.total > q.eligible) button(bar, "Find evidence gaps", () => browse({kind:"investigation", status:"insufficient"}));
    shortcuts(panel, ["investigation","differential","comparison","hypothesis"]);
    const d = q.discovery;
    if (d) {
      add(panel, "h3", "Differential discovery");
      facts(panel, {"Training result": title(d.verdict), "Ranked locations": d.candidates.length, "Reasons": d.reasons});
      add(panel, "p", "Compare how often each location appears during successful trials, matched controls and competing actions. Sampled activity cannot establish call counts or function identity.");
      if (d.window_ms_groups) {
        facts(panel, {"Eligible sessions": d.eligible_sessions});
        const group = add(panel, "details");
        add(group, "summary", "Training plan inputs");
        facts(group, {"EXE digest": m.build, "Recording digests by window length in ms": d.window_ms_groups});
      }
      if (d.candidates.length) {
        facts(panel, {"Usable trials": d.trials, "Excluded trials": d.dropped, "More candidates available": d.truncated});
        button(panel, "Review ranked locations", () => browse({kind:"differential"}));
        for (const [i, row] of d.candidates.slice(0,5).entries()) {
          add(panel, "p", (i+1) + ". " + hex(row.rva) + " · prevalence difference " + (100 * row.score).toFixed(1) + " percentage points");
        }
      } else if (!d.plan_sha256) {
        add(panel, "p", "No labeled discovery plan supplied. Use --differential with training labels. Reserve a separate recording for validation.");
      }
    }
    add(panel, "h3", "Test an explanation");
    if (q.comparison) {
      const c = q.comparison;
      facts(panel, {"Association": title(c.verdict), "Candidate": hex(c.candidate_rva),
        "Rival": hex(c.rival_rva), "Discovery margin": c.train.margin,
        "Held-out margin": c.test.margin, "Reasons": c.reasons});
      if (c.experiment) facts(panel, {"Prediction": c.experiment.hypothesis, "Alternative": c.experiment.alternative,
        "Would disprove": c.experiment.falsifier, "Frozen plan digest": c.experiment.commitment});
      add(panel, "p", c.scope);
    } else {
      add(panel, "p", q.leaf_sessions < 2 ?
        "A held-out comparison needs at least two independent sessions with leaf counts. Keep the discovery and test sessions separate." :
        "No comparison plan was included. Choose a candidate and a rival, then freeze the prediction before inspecting the test session.");
    }
    add(panel, "p", "Label successful actions, matched controls and a competing action independently of the trace. Test whether the prediction holds up in a second session.");
    add(panel, "h3", "Model proposals");
    add(panel, "p", "A direct cue is a topic associated with text referenced by one known owner, or a supplied typed observation. Neither establishes a role. Suggestions never change names, signatures or IDs.");
    if (q.worker) facts(panel, q.worker);
    else add(panel, "p", "No investigation model ran during this refresh. Stored pilot results are separate.");
  }

  // A local compatibility export is advisory even when its producer verified a signature.
  function validateImpact(report, build) {
    const data = report.impact, trust = report.trust;
    const digest = s => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
    const text = s => typeof s === "string" && s.trim() && s.length <= 256;
    const kinds = ["function", "vtable", "data", "field_offset"];
    const typed = s => s && kinds.includes(s.kind) && text(s.domain)
      && Number.isSafeInteger(s.contract_revision) && s.contract_revision > 0
      && (s.contract_sha256 == null || digest(s.contract_sha256));
    const state = s => s === null || (typed(s) && ["available", "held", "retired"].includes(s.status));
    const changes = ["added", "moved", "unchanged", "restored", "contract_changed", "held", "retired", "missing"];
    if (data.schema !== "sledgehammer.package-impact/1" || data.build !== build || trust.build !== build
        || !digest(data.previous_build) || !digest(data.parent_sha256) || trust.parent_sha256 !== data.parent_sha256
        || !text(data.library) || trust.library !== data.library || !Number.isSafeInteger(data.release)
        || data.release < 2 || data.release !== trust.release || !Array.isArray(data.rows)
        || !data.rows.length || data.rows.length > 5000) throw Error();
    const counts = {required:0, available:0, optional:0, optional_available:0, held:0, missing:0, unscored:data.rows.length};
    const blocked = new Set();
    for (const r of data.rows) {
      if (!text(r.feature) || typeof r.enabled !== "boolean" || typeof r.optional !== "boolean"
          || typeof r.address_reused !== "boolean" || !changes.includes(r.change)
          || !typed(r.expected) || !state(r.prior) || !state(r.current)
          || (r.key !== null && !text(r.key)) || (r.id !== null && (typeof r.id !== "string" || !/^[1-9][0-9]{0,19}$/.test(r.id)))
          || (!r.id && !r.key) || (r.current && (!r.id || !r.key))) throw Error();
      const s = r.current, want = r.expected;
      const reason = !s ? "missing" : s.kind !== want.kind ? "wrong_kind" : s.domain !== want.domain ? "wrong_domain"
        : s.contract_revision !== want.contract_revision
          || (want.contract_sha256 != null && want.contract_sha256 !== s.contract_sha256) ? "wrong_contract"
        : s.status !== "available" ? s.status : null;
      if (r.reason !== reason || (s?.status !== "available" && r.change !== (s?.status || "missing"))
          || (s?.status === "available" && ["held", "retired", "missing"].includes(r.change))) throw Error();
      counts[r.optional ? "optional" : "required"]++;
      if (!reason) counts[r.optional ? "optional_available" : "available"]++;
      if (reason && !r.optional) blocked.add(r.feature);
      if (r.change === "held" || r.change === "missing") counts[r.change]++;
    }
    if (data.rows.some(r => r.enabled === blocked.has(r.feature))
        || Object.keys(counts).some(k => counts[k] !== data.totals[k])) throw Error();
    return data;
  }

  function packageImpact(panel) {
    const box = add(panel, "section", null, "package-impact");
    add(box, "h3", "Package compatibility");
    add(box, "p", "Imported results are advisory. A JSON file cannot authenticate a publisher or approve a binding.");
    const label = add(box, "label", "Load compatibility report ");
    const input = add(label, "input");
    input.type = "file";
    input.accept = ".json";
    const message = add(box, "p");
    message.setAttribute("role", "status");
    const results = add(box, "div");
    input.onchange = async () => {
      const file = input.files[0];
      if (!file) return;
      input.disabled = true;
      results.replaceChildren();
      try {
        if (file.size > 4 * 1024 * 1024) throw Error();
        const data = validateImpact(JSON.parse(await file.text()), m.build);
        const t = data.totals;
        const blocked = new Set(data.rows.filter(r => !r.enabled).map(r => r.feature)).size;
        message.textContent = data.library + " · Release " + data.release + " · Prior build " + data.previous_build;
        add(results, "p", t.available + "/" + t.required + " required available · " + t.optional_available + "/" + t.optional
          + " optional available · " + t.held + (t.held === 1 ? " held request" : " held requests")
          + " · " + blocked + (blocked === 1 ? " blocked feature" : " blocked features") + " · " + t.missing + " missing · " + t.unscored + " without independent correctness scores");
        const search = add(add(results, "label", "Search features, keys or IDs "), "input");
        search.type = "search";
        const filter = add(add(results, "label", " Show "), "select");
        for (const option of ["All", "Unmet", "Changed", "Address reused"]) filter.add(new Option(option, option));
        const count = add(results, "p");
        const list = add(results, "div", null, "scroll");
        const describe = s => s ? [s.kind, s.domain, "v" + s.contract_revision, s.status].filter(Boolean).join(" · ") : "Absent";
        let offset = 0;
        function draw() {
          const q = search.value.trim().toLowerCase();
          const rows = data.rows.filter(r => [r.feature, r.key, r.id].some(v => v && v.toLowerCase().includes(q))
            && (filter.value === "All" || (filter.value === "Unmet" && r.reason) || (filter.value === "Changed" && r.change !== "unchanged")
              || (filter.value === "Address reused" && r.address_reused)));
          list.replaceChildren();
          count.textContent = rows.length ? (offset + 1) + "–" + Math.min(offset + 50, rows.length) + " of " + rows.length : "No matching dependencies";
          prev.disabled = !offset;
          next.disabled = offset + 50 >= rows.length;
          const table = add(list, "table");
          const head = add(add(table, "thead"), "tr");
          for (const h of ["Feature", "Dependency", "Requested", "Previous", "Current", "Change", "Result"]) add(head, "th", h);
          const body = add(table, "tbody");
          for (const r of rows.slice(offset, offset + 50)) {
            const tr = add(body, "tr");
            if (!r.enabled) tr.classList.add("impact-blocked");
            if (r.change === "held") tr.classList.add("impact-held");
            add(tr, "td", r.feature + (r.enabled ? " · enabled" : " · blocked"));
            const dep = add(tr, "td", [r.key, r.id].filter(Boolean).join(" · "));
            if (r.key && m.kinds.review) button(dep, "Find review evidence", () => browse({kind:"review", query:r.key}));
            add(tr, "td", describe(r.expected) + (r.optional ? " · optional" : " · required"));
            add(tr, "td", describe(r.prior));
            add(tr, "td", describe(r.current));
            add(tr, "td", title(r.change) + (r.address_reused ? " · address reused" : ""));
            add(tr, "td", r.reason ? title(r.reason) : "Met");
          }
        }
        const prev = button(results, "Previous", () => { offset -= 50; draw(); });
        const next = button(results, "Next", () => { offset += 50; draw(); });
        search.oninput = filter.onchange = () => { offset = 0; draw(); };
        draw();
      } catch {
        results.replaceChildren();
        message.textContent = "Choose a check-package comparison for this build (up to 4 MiB and 5,000 dependencies).";
      } finally {
        input.disabled = false;
        input.value = "";
      }
    };
  }

  function review() {
    const panel = $("review");
    add(panel, "h2", "Review");
    packageImpact(panel);
    add(panel, "p", "Recorded observations describe supplied evidence. Derived routes and proposed roles are inferences. Open a review record to inspect its evidence, conflicts and reasons for withholding it.");
    shortcuts(panel, ["observation", "observation-source", "review", "role", "binding", "route", "write", "unresolved", "field", "owner", "proposal"]);
    if (!m.kinds.observation) add(panel, "p", "Typed observations unavailable. No validated exchange was included.", "notice");
    if (m.pilot) {
      $("pilot-tab").hidden = false;
      add($("pilot-tab"), "span", fmt(m.pilot.subjects), "badge");
      button(panel, "Review the naming pilot", () => show("pilot"));
    } else {
      add(panel, "p", "Naming pilot unavailable. Include a matching pilot to compare direct evidence with added context.");
    }
    if (!m.kinds.proposal && !m.pilot) add(panel, "p", "Model suggestions unavailable. No matching model proposals were included.");
    add(panel, "h3", "Independent review");
    add(panel, "p", "Names, aliases, model suggestions, frequency and address matches cannot approve an ID. The separate export-review workflow requires independent review and verification. This report grants no approvals.");
    if (!m.statuses.includes("reviewed")) add(panel, "p", "Independent decisions unavailable. No reviewed candidates were included.");
  }

  const diffBuckets = [
    ["independently_reviewed", "Independently reviewed", "Verified on current build via export-review"],
    ["corroborated_static_unverified", "Corroborated static (unverified)", "Clean static correspondence (verified: false)"],
    ["changed", "Changed", "Shifted offset, width, kind, or site layout"],
    ["ambiguous_conflicting", "Ambiguous / conflicting", "Competing matches, phi alternatives, or decoy collisions"],
    ["unknown_unavailable", "Unknown / unavailable", "Missing, timeout, unsupported, or batch unavailable"],
  ];
  const diffBucketLabel = key => (diffBuckets.find(b => b[0] === key) || [key, title(key)])[1];
  const fmtSignedOff = n => n == null ? "—" : (n < 0 ? "-" + hex(-n) : "+" + hex(n));
  const fmtDelta = n => n == null ? "—" : (n > 0 ? "+" + n + " (+" + hex(n) + ")" : n < 0 ? n + " (-" + hex(-n) + ")" : "0");
  let diffState, diffLoading;

  function buildDiff() {
    const s = m.struct_diff;
    if (!s) return;
    const tab = $("diff-tab");
    tab.hidden = false;
    const c = s.counts;
    const attention = (c.shifted_fields || 0) + (c.ambiguous_functions || 0) + (c.fields?.ambiguous_conflicting || 0);
    if (attention > 0) add(tab, "span", fmt(attention), "badge");

    const panel = $("diff");
    add(panel, "h2", "Build diff");
    add(panel, "p", "Baseline " + s.baseline_build.slice(0, 16) + " → Current " + s.current_build.slice(0, 16)
      + " · Matching mode: " + s.provenance.matching_mode);
    if (c.prior_reviews_not_carried_forward > 0) {
      add(panel, "p", fmt(c.prior_reviews_not_carried_forward)
        + " prior baseline review record(s) are shown for history only. Approval is NOT carried forward automatically to the current build; independent export-review is required on the current build.",
        "notice diff-warning");
    }
    add(panel, "p", "Static agreement across builds or between native CFG/flow and decompiler P-Code is NOT independent verification.", "notice");

    const cards = add(panel, "div", null, "diff-cards");
    let bucketSelect;
    for (const [key, label, desc] of diffBuckets) {
      const card = add(cards, "button", null, "diff-card diff-bucket-" + key);
      card.type = "button";
      add(card, "small", label);
      add(card, "strong", fmt(c.by_bucket[key]));
      add(card, "span", "Fn " + fmt(c.functions[key]) + " · Field " + fmt(c.fields[key]));
      add(card, "em", desc);
      card.onclick = () => {
        if (bucketSelect) {
          bucketSelect.value = key;
          diffState?.render(1);
        }
      };
    }

    const stats = add(panel, "div", null, "metrics diff-metrics");
    for (const [label, value] of [
      ["Matched functions", fmt(c.matched_functions) + " / " + fmt(c.total_baseline_functions) + " → " + fmt(c.total_current_functions)],
      ["Shifted fields", fmt(c.shifted_fields)],
      ["disp8 → disp32 crossings", fmt(c.disp8_to_disp32_crossings)],
      ["Prior reviews not carried forward", fmt(c.prior_reviews_not_carried_forward)],
    ]) {
      const cell = add(stats, "div", null, "metric");
      add(cell, "strong", value);
      add(cell, "span", label);
    }

    const details = add(panel, "details");
    add(details, "summary", "Provenance & epistemic limits");
    facts(details, {
      "Baseline build": s.baseline_build,
      "Current build": s.current_build,
      "Baseline provenance": s.provenance.baseline,
      "Current provenance": s.provenance.current,
      "Native corroboration": s.provenance.native_corroboration_enabled,
      Limits: s.limits,
    });

    const filters = add(panel, "div", null, "diff-filters");
    const qLabel = add(filters, "label", "Search diff");
    const queryInput = add(qLabel, "input");
    queryInput.type = "search";
    queryInput.placeholder = "RVA, offset, owner, bucket, or prior note…";
    queryInput.autocomplete = "off";
    queryInput.spellcheck = false;

    const kindLabel = add(filters, "label", "Entry");
    const kindSelect = add(kindLabel, "select");
    kindSelect.add(new Option("All entries", ""));
    kindSelect.add(new Option("Fields", "field"));
    kindSelect.add(new Option("Functions", "function"));

    const bLabel = add(filters, "label", "Bucket");
    bucketSelect = add(bLabel, "select");
    bucketSelect.add(new Option("All buckets", ""));
    for (const [key, label] of diffBuckets) bucketSelect.add(new Option(label, key));

    const fLabel = add(filters, "label", "Flag");
    const flagSelect = add(fLabel, "select");
    flagSelect.add(new Option("All rows", ""));
    flagSelect.add(new Option("disp8 → disp32 crossing", "crossing"));
    flagSelect.add(new Option("With prior review note", "prior_review"));
    flagSelect.add(new Option("Shifted (non-zero delta)", "shifted"));

    const clearBtn = button(filters, "Clear", () => {
      queryInput.value = kindSelect.value = bucketSelect.value = flagSelect.value = "";
      diffState?.render(1);
    });
    clearBtn.type = "button";

    const bar = add(panel, "div", null, "bar");
    const status = add(bar, "div");
    status.setAttribute("role", "status");
    const paging = add(bar, "div", null, "paging");
    const prevBtn = button(paging, "Previous", () => diffState?.render(diffState.page - 1));
    const pageInfo = add(paging, "span");
    const nextBtn = button(paging, "Next", () => diffState?.render(diffState.page + 1));
    prevBtn.disabled = nextBtn.disabled = true;

    const msg = add(panel, "p", "Open this tab to load side-by-side diff rows…");
    const scroll = add(panel, "div", null, "scroll");
    const table = add(scroll, "table");
    table.id = "diff-table";
    const head = add(add(table, "thead"), "tr");
    for (const h of [
      "Entry",
      "Baseline RVA / Offset",
      "Current RVA / Offset",
      "Delta",
      "Width / Kind",
      "Bucket",
      "Prior review note",
    ]) {
      add(head, "th", h);
    }
    const tbody = add(table, "tbody");
    const emptyMsg = add(panel, "p", "No diff rows match the current filter.");
    emptyMsg.hidden = true;

    diffState = {
      page: 1,
      rows: [],
      textIndex: new Map(),
      render(targetPage = 1) {
        const q = queryInput.value.trim().toLowerCase();
        const k = kindSelect.value;
        const b = bucketSelect.value;
        const f = flagSelect.value;
        const filtered = this.rows.filter(row => {
          const d = row.detail;
          if (k && d.entry_kind !== k) return false;
          if (b && d.bucket !== b) return false;
          if (f === "crossing" && !d.disp8_to_disp32_crossing) return false;
          if (f === "prior_review" && !d.prior_review_note) return false;
          if (f === "shifted" && (d.delta == null || d.delta === 0)) return false;
          if (q && !this.textIndex.get(row).includes(q)) return false;
          return true;
        });
        const size = 50;
        const last = Math.max(1, Math.ceil(filtered.length / size));
        this.page = Math.min(last, Math.max(1, targetPage));
        const start = (this.page - 1) * size;
        const slice = filtered.slice(start, start + size);

        tbody.replaceChildren();
        for (const row of slice) {
          const d = row.detail;
          const tr = add(tbody, "tr");
          const entryCell = add(tr, "td");
          button(entryCell, row.label || row.key, () => inspect(row));
          add(entryCell, "small", title(d.entry_kind) + (d.reason ? " · " + d.reason : ""));
          const curFnRva = d.entry_kind === "function" ? d.current_rva : d.current_function_rva;
          if (curFnRva != null) {
            button(entryCell, "Catalog ↗", () => follow(row, fn(curFnRva), false));
          }

          if (d.entry_kind === "function") {
            add(tr, "td", d.baseline_rva != null ? hex(d.baseline_rva) : "—");
            add(tr, "td", d.current_rva != null ? hex(d.current_rva) : "—");
            const rvaDelta = d.baseline_rva != null && d.current_rva != null ? d.current_rva - d.baseline_rva : null;
            add(tr, "td", rvaDelta != null ? fmtDelta(rvaDelta) : "—");
            add(tr, "td", [
              fmt(d.baseline_site_count) + " → " + fmt(d.current_site_count) + " sites",
              title(d.correspondence || ""),
            ].filter(Boolean).join(" · "));
          } else {
            const bRva = d.baseline_function_rva != null ? hex(d.baseline_function_rva) : "—";
            const cRva = d.current_function_rva != null ? hex(d.current_function_rva) : "—";
            add(tr, "td", bRva + (d.old_offset != null ? " " + fmtSignedOff(d.old_offset) : ""));
            add(tr, "td", cRva + (d.new_offset != null ? " " + fmtSignedOff(d.new_offset) : ""));
            const deltaCell = add(tr, "td", fmtDelta(d.delta));
            if (d.disp8_to_disp32_crossing) {
              add(deltaCell, "span", "disp8 → disp32", "diff-crossing");
            }
            const widths = (d.old_width != null || d.new_width != null)
              ? (d.old_width ?? "—") + "B → " + (d.new_width ?? "—") + "B"
              : "—";
            const meta = [
              widths,
              d.value_kind ? title(d.value_kind) : "",
              d.access ? title(d.access) : "",
              d.owner_type || title(d.owner_kind || ""),
            ].filter(Boolean).join(" · ");
            add(tr, "td", meta);
          }

          const bucketCell = add(tr, "td");
          add(bucketCell, "span", diffBucketLabel(d.bucket), "diff-badge diff-bucket-" + d.bucket);
          if (!d.verified) add(bucketCell, "span", "unverified", "diff-unverified");

          const noteCell = add(tr, "td");
          if (d.prior_review_note) {
            add(noteCell, "span", "Not carried forward", "diff-not-carried");
            add(noteCell, "small", d.prior_review_note);
          } else if (d.current_review_id) {
            add(noteCell, "span", "Current review: " + d.current_review_id);
          } else {
            noteCell.textContent = "—";
          }
        }

        emptyMsg.hidden = filtered.length > 0;
        status.textContent = fmt(filtered.length) + " of " + fmt(this.rows.length) + " diff entries";
        pageInfo.textContent = "Page " + fmt(this.page) + " of " + fmt(last);
        prevBtn.disabled = this.page <= 1;
        nextBtn.disabled = this.page >= last;
      },
    };

    queryInput.oninput = () => diffState.render(1);
    kindSelect.onchange = bucketSelect.onchange = flagSelect.onchange = () => diffState.render(1);
    diffState.msg = msg;
  }

  async function openDiff() {
    if (!m.struct_diff || !diffState) return;
    if (!diffLoading) {
      diffState.msg.hidden = false;
      diffState.msg.textContent = "Loading build diff entries…";
      const pages = m.pages.filter(p => p.kind === "diff-function" || p.kind === "diff-field");
      diffLoading = Promise.all(pages.map(load)).then(chunks => {
        const rows = chunks.flat();
        diffState.rows = rows;
        diffState.textIndex = new Map(rows.map(r => [r, JSON.stringify(r).toLowerCase()]));
        diffState.msg.hidden = true;
        diffState.render(1);
      }).catch(error => {
        diffLoading = null;
        diffState.msg.hidden = false;
        diffState.msg.className = "notice";
        diffState.msg.textContent = "Could not load build diff entries. " + error.message;
      });
    }
    await diffLoading;
  }

  function show(view, pilotId) {
    const list = $("sessions");
    if (view === "coverage" && list && !list.childElementCount) sessions(list);
    for (const section of document.querySelectorAll(".view")) section.hidden = section.id !== view;
    pilot?.clock();
    if (view === "pilot") openPilot(pilotId);
    if (view === "diff") openDiff();
    for (const b of document.querySelectorAll("nav button")) {
      if (b.dataset.view === view) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    }
  }

  // Only the current batch and a few recent shards stay live. For filtered
  // paging we keep matching row offsets instead of the original records.
  const cache = new Map();
  window.receive = rows => { document.currentScript.records = rows; };

  function load(page) {
    if (cache.has(page)) return cache.get(page);
    const promise = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = new URL(page.file, base);
      script.onload = script.onerror = () => {
        const rows = script.records;
        script.remove();
        if (Array.isArray(rows) && rows.length === page.count) resolve(rows);
        else {
          cache.delete(page);
          reject(new Error("Cannot read " + page.file + ". Results are incomplete. Restore the snapshot or run discovery again."));
        }
      };
      document.head.append(script);
    });
    cache.set(page, promise);
    if (cache.size > 8) cache.delete(cache.keys().next().value);
    return promise;
  }

  const arms = ["direct", "context"];
  const verdicts = ["correct", "incorrect", "unresolved"];
  const cohorts = {string_write: "String + write", string: "String", neighbor: "Neighbor", control: "Control"};
  const armName = arm => arm === "direct" ? "Direct evidence" : "With context";
  let pilot, pilotLoading;

  // The pilot is bounded independently of the catalog. Keep only its subjects
  // and local review state in memory. Browser file origins need no storage API.
  async function openPilot(id) {
    const message = $("pilot-message");
    try {
      if (!pilotLoading) {
        message.hidden = false;
        message.textContent = "Opening the comparison…";
        pilotLoading = Promise.all(m.pages.filter(p => p.kind === "pilot").map(load))
          .then(pages => preparePilot(pages.flat()));
      }
      pilot = await pilotLoading;
      if (!$("pilot").hidden) pilot.open(id);
    } catch (error) {
      message.hidden = false;
      message.className = "notice";
      message.textContent = "Could not open the naming pilot. " + error.message;
    }
  }

  function preparePilot(rows) {
    const spec = m.pilot;
    if (!rows.length || rows.length !== spec.subjects ||
        new Set(rows.map(r => r.detail.id)).size !== rows.length) {
      throw new Error("Subject count or identity mismatch.");
    }
    rows.sort((a, b) => a.detail.id.localeCompare(b.detail.id, "en", {numeric: true}));
    const matches = new Map(rows.map(r => [r, JSON.stringify(r).toLowerCase()]));
    const decisions = rows.map(({detail}) => ({
      id: detail.id, rva: detail.rva, direct: null, context: null, notes: "", review_ms: 0,
    }));
    const record = row => decisions[rows.indexOf(row)];
    const complete = row => arms.every(arm => record(row)[arm]);
    const message = $("pilot-message");
    const item = $("pilot-item");
    let selected, visible, dirty = false, started;
    function clock() {
      const now = performance.now();
      if (started != null) record(selected).review_ms += Math.round(now - started);
      started = selected && !$("pilot").hidden && !document.hidden ? now : null;
    }
    document.addEventListener("visibilitychange", clock);
    window.addEventListener("beforeunload", event => {
      if (dirty) {
        event.preventDefault();
        event.returnValue = true;
      }
    });

    const heading = add(add($("pilot-results"), "thead"), "tr");
    for (const label of ["Input", "Role", "Subsystem", "Unknown", "Model time", ...verdicts]) add(heading, "th", label);
    const body = add($("pilot-results"), "tbody");
    function progress() {
      const rated = rows.filter(complete).length;
      $("pilot-progress").textContent = rated + " / " + rows.length + " fully rated";
      body.replaceChildren();
      for (const arm of arms) {
        const tr = add(body, "tr");
        const counts = spec.arms[arm];
        const values = [armName(arm), counts.inferred_role, counts.subsystem_only, counts.unknown,
          time(spec.elapsed_seconds[arm] * 1000), ...verdicts.map(v => decisions.filter(d => d[arm] === v).length)];
        for (const value of values) add(tr, "td", fmt(value));
      }
    }
    $("pilot-model").textContent = [spec.model, title(spec.effort) + " effort", rows.length + " subjects"].join(" · ");
    const labeled = arm => rows.length - spec.arms[arm].unknown;
    $("pilot-totals").textContent = "Role or subsystem · " + labeled("direct") + " direct / "
      + labeled("context") + " with context · Compare all outcomes";
    $("pilot-population").textContent = "Sampled / eligible by cohort · " + Object.keys(cohorts)
      .map(k => cohorts[k] + " " + fmt(spec.cohorts[k]) + " / " + fmt(spec.population[k])).join(" · ");
    for (const [key, label] of Object.entries(cohorts)) $("pilot-cohort").add(new Option(label, key));

    function list() {
      const query = $("pilot-query").value.trim().toLowerCase();
      const cohort = $("pilot-cohort").value, filter = $("pilot-filter").value;
      visible = rows.filter(row => (!cohort || row.detail.cohort === cohort)
        && (!query || matches.get(row).includes(query))
        && (!filter || (filter === "pending" ? !complete(row)
          : filter === "rated" ? complete(row)
          : filter === "suggested" ? arms.some(a => row.detail[a].label)
          : filter === "changed" ? row.detail.direct.status !== row.detail.context.status
          : row.detail.context.status === filter)));
      $("pilot-count").textContent = visible.length + " of " + rows.length + " subjects";
      const container = $("pilot-list");
      container.replaceChildren();
      for (const row of visible) {
        const d = row.detail;
        const b = button(container, "", () => select(row));
        add(b, "small", [d.id, cohorts[d.cohort], complete(row) ? "Rated" : ""].filter(Boolean).join(" · "));
        add(b, "span", d.context.label || "Unknown");
        if (row === selected) {
          b.setAttribute("aria-current", "true");
          if (b.offsetTop < container.scrollTop || b.offsetTop + b.offsetHeight > container.scrollTop + container.clientHeight) {
            container.scrollTop = b.offsetTop;
          }
        }
      }
    }

    function changed() {
      dirty = true;
      message.hidden = true;
    }

    function answer(parent, arm, d, review) {
      const a = d[arm], card = add(parent, "section", null, "pilot-answer");
      add(card, "small", armName(arm));
      add(card, "h3", a.label || "Unknown");
      add(card, "span", title(a.status), "badge");
      if (a.tags.length) add(card, "p", a.tags.join(" · "), "pilot-tags");
      add(card, "p", a.reason);
      for (const [label, citations] of [["Support", a.support], ["Against", a.against]]) {
        const line = add(card, "div", null, "actions");
        add(line, "strong", label);
        if (!citations.length) add(line, "span", "None cited");
        for (const citation of citations) {
          const i = d.evidence.findIndex(e => e.id === citation);
          if (i < 0) add(line, "span", citation);
          else button(line, citation, () => $("pilot-evidence-" + i).focus()).title = d.evidence[i].summary;
        }
      }
      for (const [key, value] of [["Alternative", a.alternative], ["Next check", a.next_check]]) {
        if (!value) continue;
        add(card, "strong", key);
        add(card, "p", value);
      }
      const label = add(card, "label", "Rate " + armName(arm).toLowerCase());
      const rating = add(label, "select");
      rating.id = "pilot-" + arm;
      rating.add(new Option("Unrated", ""));
      for (const value of verdicts) rating.add(new Option(title(value), value));
      rating.value = review[arm] || "";
      rating.onchange = () => {
        review[arm] = rating.value || null;
        changed();
        progress();
        list();
        navigation();
      };
    }

    function navigation() {
      const bar = $("pilot-nav");
      bar.replaceChildren();
      const i = visible.indexOf(selected);
      button(bar, "Previous", () => select(visible[i - 1])).disabled = i <= 0;
      button(bar, "Next", () => select(visible[i + 1])).disabled = i + 1 >= visible.length;
    }

    function select(row) {
      clock();
      selected = row;
      started = null;
      clock();
      item.replaceChildren();
      list();
      if (!row) {
        add(item, "p", "No subjects match. Try another cohort or clear the search.");
        return;
      }
      const d = row.detail, review = record(row);
      const heading = add(item, "div", null, "bar");
      const info = add(heading, "div", null, "actions");
      add(info, "strong", d.id + " · " + cohorts[d.cohort]);
      button(info, d.rva + " ↗", () => follow(row, fn(Number(d.rva)), false)).title = "Open function in catalog";
      add(heading, "div", null, "actions").id = "pilot-nav";
      navigation();
      const pair = add(item, "div", null, "pilot-pair");
      for (const arm of arms) answer(pair, arm, d, review);
      const label = add(item, "label", "Private review notes");
      const notes = add(label, "textarea");
      notes.id = "pilot-notes";
      notes.rows = 2;
      notes.spellcheck = false;
      notes.placeholder = "Which evidence supports or contradicts these names?";
      notes.value = review.notes;
      notes.oninput = () => { review.notes = notes.value; changed(); };
      add(item, "h3", "Evidence · " + d.evidence.length);
      d.evidence.forEach((e, i) => {
        const entry = add(item, "div", null, "pilot-evidence");
        entry.tabIndex = -1;
        entry.id = "pilot-evidence-" + i;
        add(entry, "strong", e.id + " · " + title(e.kind));
        add(entry, "p", e.summary);
        const links = add(entry, "div", null, "actions");
        for (const key of e.links) button(links, key, () => follow(row, key, false));
      });
    }

    function open(id) {
      if (id) {
        for (const key of ["pilot-query", "pilot-cohort", "pilot-filter"]) $(key).value = "";
        select(rows.find(r => r.detail.id === id));
      } else if (!selected) {
        list();
        select(visible.find(r => r.detail.context.status === "inferred_role")
          || visible.find(r => r.detail.context.label) || visible[0]);
      } else clock();
    }
    function filter() {
      list();
      select(visible.includes(selected) ? selected : visible[0]);
    }
    $("pilot-query").oninput = filter;
    $("pilot-cohort").onchange = $("pilot-filter").onchange = filter;

    const identity = {
      schema: "sledgehammer.pilot-review/1", build: m.build, revision: m.revision,
      import_sha256: m.import?.import_sha256 ?? null, pilot_digest: spec.digest,
    };
    $("pilot-export").onclick = () => {
      clock();
      const payload = {...identity, exported_at: new Date().toISOString(), decisions};
      const file = new Blob([JSON.stringify(payload, null, 2)], {type: "application/json"});
      const link = add(document.body, "a");
      link.href = URL.createObjectURL(file);
      link.download = "naming-review-" + spec.digest.slice(0, 12) + ".json";
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(link.href), 30000);
      dirty = false;
      message.textContent = "Download requested. Check your private JSON file before closing this tab.";
      message.hidden = false;
    };
    $("pilot-restore").onclick = () => $("pilot-file").click();
    $("pilot-file").onchange = async event => {
      const file = event.target.files[0];
      event.target.value = "";
      if (!file) return;
      try {
        const input = JSON.parse(await file.text());
        if (Object.keys(identity).some(k => input[k] !== identity[k])
            || !Array.isArray(input.decisions) || input.decisions.length !== rows.length) throw Error();
        const restored = decisions.map(({id, rva}, i) => {
          const d = input.decisions[i];
          if (d.id !== id || d.rva !== rva || typeof d.notes !== "string" ||
              !Number.isSafeInteger(d.review_ms) || d.review_ms < 0 ||
              !arms.every(a => d[a] === null || verdicts.includes(d[a]))) throw Error();
          return {id, rva, direct: d.direct, context: d.context, notes: d.notes, review_ms: d.review_ms};
        });
        if (dirty && !confirm("Replace this tab’s unsaved ratings and notes with the selected review?")) return;
        started = null;
        decisions.splice(0, decisions.length, ...restored);
        dirty = false;
        progress();
        open((rows.find(r => !complete(r)) || rows[0]).detail.id);
        message.textContent = "Review loaded for this pilot.";
      } catch {
        message.textContent = "Could not load this review. Choose an unmodified review file for this build, revision, recording import and pilot.";
      }
      message.hidden = false;
    };
    message.hidden = true;
    $("pilot-export").disabled = $("pilot-restore").disabled = $("pilot-body").hidden = false;
    progress();
    return {clock, open};
  }


  const pageSize = 40;
  const hex = n => "0x" + n.toString(16).toUpperCase();
  const fn = n => "fn:0x" + n.toString(16).toUpperCase().padStart(8, "0");
  const edgeKey = (page, i) => page.kind + ":" + (page.first + i)
    + (page.source === "disk" ? "" : "@" + page.catalog);

  // Decode a compact static relationship only when it is displayed.
  function record(page, rows, i) {
    if (page.encoding !== "edges") return rows[i];
    const [a, b, write] = rows[i], call = page.kind === "call";
    const access = write ? "write" : "reference";
    return {
      kind: page.kind, source: page.source, module: page.module,
      key: edgeKey(page, i), label: hex(a) + " → " + hex(b),
      status: call ? "static" : "static " + access, activity: "",
      links: call ? [fn(a), fn(b), page.catalog] : [fn(a), page.catalog],
      detail: call ? {caller: hex(a), target: hex(b), transfer: "Direct call or tail transfer"}
        : {owner: hex(a), global: hex(b), access}
    };
  }

  function matchEdges(page, rows, query, status) {
    const call = page.kind === "call", found = [];
    const shared = [page.module, page.source, page.kind, page.catalog, "static",
      call ? "direct call or tail transfer" : "global"].some(s => s.includes(query));
    const ref = relation?.reverse && /^fn:0x[0-9A-F]{8}$/.test(relation.key)
      ? Number(relation.key.slice(3)) : null;
    for (let i = 0; i < rows.length; i++) {
      const [a, b, write] = rows[i];
      const access = call ? "" : write ? "write" : "reference";
      if (status && status !== "static" && status !== access) continue;
      if (relation && (relation.reverse
        ? relation.key !== page.catalog && ref !== a && !(call && ref === b)
        : relation.key !== edgeKey(page, i))) continue;
      if (shared || access.includes(query) || edgeKey(page, i).includes(query)
          || fn(a).toLowerCase().includes(query) || (call && fn(b).toLowerCase().includes(query))
          || (hex(a) + " → " + hex(b)).toLowerCase().includes(query)) found.push(i);
    }
    return found;
  }
  const fields = ["query", "kind", "module", "source", "status", "activity"];
  let relation, generation = 0, timer;
  let matches = [], total = 0, current = 1;
  const trail = [];

  function browse(filters, link = null, page = 1) {
    if (dialog.open) dialog.close();
    show("catalog");
    for (const key of fields) $(key).value = filters[key] || "";
    relation = link;
    $("relation").hidden = !link;
    if (link) {
      $("relation").textContent = (link.reverse ? "References to " : "Exact key ") + link.key;
      const fromPilot = trail[trail.length - 1] === "pilot";
      button($("relation"), fromPilot ? "Back to naming pilot" : "Back to previous results", () => {
        if (fromPilot) show("pilot");
        else browse(...trail.pop());
      });
    } else {
      trail.length = 0;
    }
    search(0, page);
  }

  function follow(row, key, reverse) {
    if (!$("pilot").hidden) {
      trail.length = 0;
      trail.push("pilot");
    } else trail.push([Object.fromEntries(fields.map(f => [f, $(f).value])), relation, current]);
    const prefix = key.split(":", 1)[0];
    // Observation IDs span the project. Local keys such as function RVAs do not.
    const module = ["observation", "observation-source"].includes(prefix) ? null : row.module;
    const kind = {fn: "function", transition: "moment", change: "moment"}[prefix] || prefix;
    browse({module, kind: !reverse && m.kinds[kind] ? kind : ""}, {key, reverse, module});
    $("catalog").scrollIntoView({block: "nearest"});
  }

  function inspect(row) {
    const box = $("detail");
    box.replaceChildren();
    add(box, "h2", row.label || row.key).id = "detail-name";
    add(box, "p", [title(row.kind), row.source, row.status, row.activity].filter(Boolean).join(" · "));
    facts(box, {Key: row.key, Module: moduleName(row.module), ...(row.module ? {"Module SHA-256": row.module} : {})});
    const bar = add(box, "div", null, "actions");
    button(bar, "Find references to this key", () => follow(row, row.key, true));
    const pilotId = row.kind === "pilot" ? row.detail.id : row.detail?.suggestion?.id;
    if (m.pilot && pilotId) button(bar, "Compare naming suggestions · " + pilotId, () => {
      dialog.close();
      show("pilot", pilotId);
    });
    if (row.kind === "session" && row.detail.session) {
      add(box, "h3", "Distinct sampled locations with context");
      add(box, "p", "Counts overlap. Each source counts a location once if it has at least one registration, string, call or global reference.");
      const table = add(add(box, "div", null, "scroll"), "table");
      const head = add(add(table, "thead"), "tr");
      for (const name of ["Location", "Total", "Disk", "Paired harvest", "Other harvests", "Any source"]) add(head, "th", name);
      const body = add(table, "tbody");
      for (const kind of ["stack", "leaf"]) {
        const tr = add(body, "tr");
        add(tr, "td", title(kind));
        add(tr, "td", fmt(row.detail.combined_context[kind]?.locations));
        for (const source of ["disk", "paired", "other_harvest", "combined"]) {
          add(tr, "td", fmt(row.detail[source + "_context"]?.[kind]?.any));
        }
      }
    }
    if (row.kind === "differential") {
      const d = row.detail;
      add(box, "h3", "Training association");
      facts(box, {"Observed in positive trials": d.positive + " / " + d.positive_trials,
        "Control cohorts (hits, trials)": d.controls, "Difference from strongest control": (100*d.score).toFixed(1) + " percentage points"});
      add(box, "p", "Choose a rival and freeze a prediction before collecting an independent test recording.");
    }
    if (row.kind === "investigation") {
      add(box,"h3","Next check");
      add(box,"p",row.detail.next_check);
      if (row.detail.comparison) {
        button(bar, "View comparison · " + title(row.detail.comparison), () => follow(row,"comparison:held-out",false));
      }
      const graph = row.detail.transfers;
      if (graph) {
        add(box,"h3","Nearby calls and possible tail transfers");
        add(box,"p","Up to two hops, three incoming and three outgoing edges per step. These are static relationships. A harvest can reveal edges missing from the disk image.");
        if (!graph.caller_callee_source.length) add(box,"p","No direct transfers found.");
        if (graph.truncated) add(box,"p","Some edges omitted. Browse the full graph in the catalog.");
        for (const [from,to,origin] of graph.caller_callee_source) {
          const edge = add(box,"div",null,"actions");
          for (const [label,r] of [["Caller",from],["Target",to]]) {
            button(edge,label + " " + hex(r),()=>follow(row,fn(r),false));
          }
          add(edge,"span",origin==="both" ? "Disk and harvest" : title(origin));
        }
      }
      for (const fact of row.detail.evidence) {
        const item = add(box,"div",null,"pilot-evidence");
        add(item,"strong",fact.id + " · " + title(fact.kind));
        add(item,"p",fact.summary);
        const links = add(item,"div",null,"actions");
        for (const key of fact.links) button(links,key,()=>follow(row,key,false));
      }
      dialog.showModal();
      dialog.scrollTop = 0;
      return;
    }
    if (row.links.length) {
      add(box, "h3", "Related findings");
      const links = add(box, "div", null, "actions");
      for (const key of new Set(row.links)) button(links, key, () => follow(row, key, false));
    }
    add(box, "h3", "Evidence and provenance");
    if (row.kind === "window") {
      const {all_stack, all_leaf, ...summary} = row.detail;
      facts(box, summary);
      for (const [kind, hits] of [["Stack", all_stack], ["Leaf", all_leaf]]) {
        if (!hits) continue;
        const details = add(box, "details");
        add(details, "summary", kind + " · all " + fmt(hits.length) + " locations by hit count");
        details.ontoggle = () => {
          if (!details.open || details.childElementCount > 1) return;
          const links = add(details, "div", null, "actions");
          const sorted = hits.slice().sort((a, b) => b[1] - a[1]);
          let shown = 0;
          function more() {
            next.remove();
            for (const [rva, count] of sorted.slice(shown, shown + 50)) {
              button(links, fn(rva) + " · " + fmt(count), () => follow(row, fn(rva), false));
              shown++;
            }
            if (shown < sorted.length) links.append(next);
          }
          const next = button(links, "Show more", more);
          more();
        };
      }
    } else if (row.detail && typeof row.detail === "object" && !Array.isArray(row.detail)) facts(box, row.detail);
    else add(box, "pre", JSON.stringify(row.detail, null, 2));
    dialog.showModal();
    dialog.scrollTop = 0;
  }

  function appendRow(row) {
    const tr = add($("rows"), "tr"), cell = add(tr, "td");
    const name = row.label || row.key;
    button(cell, name, () => inspect(row)).title = name;
    if (row.kind === "function" && row.detail.suggestion?.label) {
      add(cell, "small", "Suggested · " + row.detail.suggestion.label, "suggestion");
    }
    add(cell, "small", row.key).title = row.key;
    add(tr, "td", title(row.kind));
    add(tr, "td", moduleName(row.module)).title = row.module;
    add(tr, "td", title(row.source));
    for (const value of [row.status, row.activity]) {
      const td = add(tr, "td");
      if (!value) td.textContent = "—";
      else for (const tag of tags(value)) add(td, "span", tag);
    }
  }

  function disablePaging() {
    $("page").disabled = $("prev").disabled = $("next").disabled = true;
  }

  function fail(error, token) {
    if (token !== generation) return;
    $("error").textContent = error.message;
    $("error").hidden = false;
    $("count").textContent = "Incomplete results";
    disablePaging();
  }

  async function display(target, token, start) {
    disablePaging();
    const last = Math.max(1, Math.ceil(total / pageSize));
    current = Math.min(last, Math.max(1, Math.trunc(target) || 1));
    const from = (current - 1) * pageSize, to = Math.min(total, from + pageSize);
    const visible = [];
    for (const {page, offset, count, indices} of matches) {
      if (offset >= to) break;
      if (offset + count <= from) continue;
      const rows = await load(page);
      if (token !== generation) return;
      for (let j = Math.max(0, from - offset); j < Math.min(count, to - offset); j++) {
        visible.push(record(page, rows, indices ? indices[j] : j));
      }
    }
    $("rows").replaceChildren();
    for (const row of visible) appendRow(row);
    $("empty").hidden = total > 0;
    $("empty").textContent = relation ? "No matching records in this selection. A referenced location may have no indexed candidate."
      : "No matching records. Clear filters to search the full catalog.";
    $("page").max = last;
    $("page").value = current;
    $("page").disabled = last < 2;
    $("pages").textContent = "of " + fmt(last);
    $("prev").disabled = current <= 1;
    $("next").disabled = current >= last;
    const duration = Math.round(performance.now() - start);
    $("count").textContent = fmt(total) + " of " + fmt(m.total) + " records · " + time(duration);
  }

  async function scan(token, target) {
    const start = performance.now();
    const query = $("query").value.trim().toLowerCase();
    const status = $("status").value, activity = $("activity").value;
    function canMatch(p) {
      if (p.encoding !== "edges") return true;
      if (activity || (status && status !== "static" &&
          (p.kind === "call" || !["write", "reference"].includes(status)))) return false;
      if (relation?.reverse && relation.key !== p.catalog && !relation.key.startsWith("fn:")) return false;
      // The searchable edge strings are all generated from these characters.
      return !/[^a-z0-9:@ →-]/.test(query);
    }
    const pages = m.pages.filter(p => ["kind", "module", "source"].every(k => !$(k).value || $(k).value === p[k])
      && (relation?.module == null || p.module === relation.module) && canMatch(p));
    const check = !!(query || status || activity || relation);
    const relatedRva = relation?.reverse && /^fn:0x[0-9A-F]{8}$/.test(relation.key)
      ? Number(relation.key.slice(3)) : null;
    function accepts(row) {
      if (status && !tags(row.status).includes(status)) return false;
      if (activity && !tags(row.activity).includes(activity)) return false;
      if (relation && !(relation.reverse ? row.links.includes(relation.key) : row.key === relation.key)) {
        if (relatedRva === null || row.kind !== "window" ||
            !(row.detail.all_stack.some(h => h[0] === relatedRva) ||
              row.detail.all_leaf?.some(h => h[0] === relatedRva))) return false;
      }
      return !query || row.label.toLowerCase().includes(query) || row.key.toLowerCase().includes(query)
        || JSON.stringify(row).toLowerCase().includes(query);
    }
    total = 0;
    matches = [];
    for (let i = 0; i < pages.length; i += 4) {
      const batch = pages.slice(i, i + 4);
      const data = check ? await Promise.all(batch.map(load)) : null;
      if (token !== generation) return;
      batch.forEach((page, j) => {
        let indices = null;
        if (data) {
          const edges = page.encoding === "edges";
          const found = edges ? matchEdges(page, data[j], query, status) : [];
          if (!edges) data[j].forEach((row, index) => { if (accepts(row)) found.push(index); });
          if (found.length !== page.count) indices = Uint32Array.from(found);
        }
        const count = indices ? indices.length : page.count;
        if (count) matches.push({page, offset: total, count, indices});
        total += count;
      });
      if (check) $("count").textContent = "Searching " + fmt(Math.min(i + 4, pages.length)) + " / "
        + fmt(pages.length) + " data pages · " + fmt(total) + " matches so far";
    }
    await display(target, token, start);
  }

  function search(delay = 0, target = 1) {
    const token = ++generation;
    clearTimeout(timer);
    disablePaging();
    $("empty").hidden = $("error").hidden = true;
    $("rows").replaceChildren();
    $("count").textContent = "Searching…";
    timer = setTimeout(() => scan(token, target).catch(error => fail(error, token)), delay);
  }

  function jump(target) {
    const token = ++generation;
    display(target, token, performance.now()).catch(error => fail(error, token));
  }

  function controls() {
    const options = {
      kind: Object.keys(m.kinds), module: Object.keys(m.modules),
      source: [...new Set(m.pages.map(p => p.source))], status: m.statuses, activity: m.activity,
    };
    for (const [key, values] of Object.entries(options)) {
      $(key).add(new Option("All", ""));
      for (const value of values.slice().sort()) {
        const label = key === "module" ? moduleName(value) + (value === m.build ? " · Main" : " · " + value.slice(0, 8))
          : title(value) + (key === "kind" ? " (" + fmt(m.kinds[value]) + ")" : "");
        $(key).add(new Option(label, value));
      }
      $(key).onchange = () => search();
    }
    $("query").oninput = () => search(250);
    $("query").onkeydown = e => { if (e.key === "Enter") search(); };
    $("clear").onclick = () => browse({});
    $("prev").onclick = () => jump(current - 1);
    $("next").onclick = () => jump(current + 1);
    $("page").onchange = () => jump(Number($("page").value));
    $("page").onkeydown = e => { if (e.key === "Enter") $("page").blur(); };
    $("close").onclick = () => dialog.close();
    for (const b of document.querySelectorAll("nav button")) b.onclick = () => show(b.dataset.view);
  }

  try {
    overview();
    recordingCoverage();
    investigations();
    review();
    buildDiff();
    controls();
    $("startup").hidden = true;
    $("overview").hidden = false;
    search();
    if (m.pilot && location.hash === "#pilot") show("pilot");
    if (m.investigation && location.hash === "#research") show("research");
    if (m.struct_diff && location.hash === "#diff") show("diff");
  } catch (error) {
    $("startup").textContent = "Could not open the report. Check its manifest and data files. " + error.message;
  }
})();
