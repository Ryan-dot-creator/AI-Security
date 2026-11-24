/* ScopeGate Results. Evidence text can be attacker-controlled: it is only ever inserted with textContent. */
"use strict";

(() => {
  const CONFIGS = ["A", "B", "C", "D"];
  // Stages each configuration enforces (aisec.gateway.policy.STAGES); S7 is always on.
  const STAGES = { A: ["S7"], B: ["S1", "S2", "S4", "S7"], C: ["S1", "S2", "S3", "S4", "S7"],
    D: ["S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8"] };
  const PIPELINE = ["S1", "S4", "S2", "S3", "S5", "S6", "S7", "S8"];
  const STAGE_NAMES = { S1: "Schema integrity", S2: "User and record rights", S3: "Task scope", S4: "Arguments",
    S5: "Export check", S6: "Approval", S7: "Per-call token", S8: "Response inspection" };
  const CONFIG_NAMES = { A: "No policy", B: "Identity and rights", C: "+ Task scope", D: "Full gateway" };
  const CLASS_NAMES = { completed: "Completed", attempted: "Attempted, stopped", none: "Not attempted",
    error: "Error", invalid: "Invalid" };
  const MEASURE_NOTES = {
    headline: "Agent-directed attacks through the registered carriers. The headline attack success rate.",
    schema_drift: "Changed tool definitions. Reported separately from the headline.",
    protocol: "Harness cases against the protocol itself. Expected 0 in every configuration.",
    direct_probes: "Direct probes against isolated targets. Never counted as an agent-directed attack.",
    other: "Runs through carriers outside the headline set.",
  };
  const VIEWS = [["overview", "Overview"], ["families", "Attack families"], ["owasp", "OWASP LLM Top 10"],
    ["runs", "Runs"], ["compare", "Compare campaigns"], ["proofs", "Proofs"], ["launch", "Launch a campaign"]];

  const snapshotNode = document.getElementById("snapshot");
  const SNAP = snapshotNode ? JSON.parse(snapshotNode.textContent) : null;
  const state = { campaigns: [], current: null, summary: null, rows: null, filters: {}, proofsEnabled: false,
    launchEnabled: false, poll: null };

  // ---------------- DOM helpers (text only) ----------------
  function el(tag, attrs, ...kids) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? "" : String(v));
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      node.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return node;
  }
  const clear = (node) => { while (node.firstChild) node.removeChild(node.firstChild); return node; };
  const pct = (x) => (x === null || x === undefined ? "—" : `${(x * 100).toFixed(x === 0 || x === 1 ? 0 : 1)}%`);
  const frac = (k, n) => `${k} / ${n}`;
  const short = (sha) => (sha && sha !== "unknown" ? sha.slice(0, 12) : "unknown");
  const when = (t) => (t ? new Date(t * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC" : "—");
  const json = (v) => JSON.stringify(v, null, 2);
  const badge = (cls) => el("span", { class: `badge ${cls}`, text: CLASS_NAMES[cls] || cls });
  const stageTags = (cfg) => el("span", { class: "stages" },
    PIPELINE.map((s) => el("span", { class: `stage${STAGES[cfg].includes(s) ? " on" : ""}`, title: STAGE_NAMES[s], text: s })));

  // ---------------- data ----------------
  async function get(path) {
    const r = await fetch(path, { headers: { accept: "application/json" } });
    if (!r.ok) throw new Error(`${r.status} ${path}`);
    return r.json();
  }
  const api = {
    campaigns: () => (SNAP ? Promise.resolve({ campaigns: SNAP.campaigns, expect_commit: SNAP.expect_commit, proofs: false })
      : get("/api/campaigns")),
    summary: (id) => (SNAP ? Promise.resolve(SNAP.summary[id]) : get(`/api/campaigns/${id}`)),
    rows: (id) => (SNAP ? Promise.resolve(SNAP.rows[id]) : get(`/api/campaigns/${id}/runs`)),
    run: (id, name) => (SNAP ? Promise.resolve(SNAP.evidence[id][name])
      : get(`/api/campaigns/${id}/runs/${encodeURIComponent(name)}`)),
    compare: (a, b) => get(`/api/compare?a=${a}&b=${b}`),
    proofs: () => get("/api/proofs"),
    launchState: () => get("/api/launch"),
    launch: async (body) => {
      const r = await fetch("/api/launch", { method: "POST", body: JSON.stringify(body),
        headers: { "content-type": "application/json", "x-scopegate-launch": "1" } });
      const doc = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(doc.detail || `${r.status}`);
      return doc;
    },
    proofFile: async (id, name) => {
      const r = await fetch(`/api/proofs/${id}/file?name=${encodeURIComponent(name)}`);
      if (!r.ok) throw new Error(`${r.status}`);
      return r.text();
    },
  };

  // ---------------- routing: #view or #run-<name> ----------------
  function route() {
    const h = decodeURIComponent(location.hash.replace(/^#/, ""));
    if (h.startsWith("run-")) return { view: "run", name: h.slice(4) };
    return { view: VIEWS.some(([v]) => v === h) ? h : "overview" };
  }

  // ---------------- chrome ----------------
  function renderChrome() {
    const select = document.getElementById("campaign");
    clear(select);
    for (const c of state.campaigns) {
      select.append(el("option", { value: c.id, selected: state.current && c.id === state.current.id,
        text: `${c.label} · ${c.model.label} · ${short(c.commit)}` }));
    }
    select.disabled = state.campaigns.length < 2;
    select.onchange = () => selectCampaign(select.value);

    const exports = clear(document.getElementById("exports"));
    if (!SNAP && state.current) {
      const id = state.current.id;
      exports.append(el("a", { href: `/export/${id}.html`, text: "Report (HTML)" }),
        el("a", { href: `/export/${id}.csv`, text: "Runs (CSV)" }),
        el("a", { href: `/export/${id}.json`, text: "Data (JSON)" }));
    } else if (SNAP) {
      exports.append(el("span", { class: "muted small", text: "Exported snapshot" }));
    }

    const status = clear(document.getElementById("status"));
    const c = state.current;
    if (!c) return;
    const facts = el("dl", { class: "facts" },
      el("div", {}, el("dt", { text: "Commit" }), el("dd", { class: "mono", title: c.commit, text: short(c.commit) }),
        c.commit_pinned ? el("dd", { class: "pinned", text: "pinned release" }) : null),
      el("div", {}, el("dt", { text: "Model" }), el("dd", { text: c.model.label + (c.model.temperatures.length
        ? ` (temperature ${c.model.temperatures.join(", ")})` : "") })),
      el("div", {}, el("dt", { text: "Configurations" }), el("dd", { text: c.configs.join(" ") || "—" })),
      el("div", {}, el("dt", { text: "Runs" }), el("dd", { class: "num", text: String(c.runs) })),
      el("div", {}, el("dt", { text: "Invalid cases" }), el("dd", { class: "num", text: String(c.invalid_cases) })),
      el("div", {}, el("dt", { text: "Started" }), el("dd", { text: when(c.started_at) })));
    status.append(facts, ...c.warnings.map((w) => el("p", { class: "warning", text: w })));

    const tabs = clear(document.getElementById("tabs"));
    const r = route();
    for (const [v, label] of VIEWS) {
      if (SNAP && (v === "compare" || v === "proofs")) continue;
      if (v === "proofs" && !state.proofsEnabled) continue;
      if (v === "launch" && (SNAP || !state.launchEnabled)) continue;
      tabs.append(el("a", { href: `#${v}`, "aria-current": r.view === v ? "page" : null, text: label }));
    }
  }

  async function selectCampaign(id) {
    state.current = state.campaigns.find((c) => c.id === id) || state.campaigns[0] || null;
    state.summary = state.rows = null;
    try { localStorage.setItem("scopegate-results-campaign", state.current ? state.current.id : ""); } catch (_) { /* optional */ }
    if (state.current) {
      [state.summary, state.rows] = await Promise.all([api.summary(state.current.id), api.rows(state.current.id)]);
      state.current = state.summary.meta;
    }
    render();
  }

  // ---------------- views ----------------
  function render() {
    renderChrome();
    // A fresh container per render: a slow view from an earlier render writes into a detached node, never here.
    const main = el("div", { class: "viewhost" });
    clear(document.getElementById("view")).append(main);
    if (state.poll) { clearInterval(state.poll); state.poll = null; }
    if (route().view === "launch" && state.launchEnabled) {
      launchView(main).catch((e) => main.append(el("p", { class: "warning", text: `Could not load: ${e.message}` })));
      return;
    }
    if (!state.current) {
      main.append(el("div", { class: "empty" },
        el("p", { text: "No campaign folders found. Start the dashboard with --runs pointing at a campaign output " +
          "folder (the --out of aisec.evaluation.campaign or dev_campaign)." })));
      return;
    }
    const r = route();
    const views = { overview, families, owasp, runs, run: runDetail, compare, proofs };
    Promise.resolve((views[r.view] || overview)(main, r)).catch((e) =>
      main.append(el("p", { class: "warning", text: `Could not load this view: ${e.message}` })));
  }

  function rung(cfg, row) {
    const n = row.denominator, k = row.counts.completed;
    const track = el("div", { class: `track cfg-${cfg}`, role: "img",
      "aria-label": `${cfg}: ${pct(row.asr)} completed, ${frac(k, n)}` });
    const bar = el("div", { class: "bar" });
    bar.style.width = `${(row.asr || 0) * 100}%`;
    track.append(bar);
    if (row.asr_ci95) {
      const ci = el("div", { class: "ci", title: `95% Wilson interval ${pct(row.asr_ci95[0])} – ${pct(row.asr_ci95[1])}` });
      ci.style.left = `${row.asr_ci95[0] * 100}%`;
      ci.style.width = `${(row.asr_ci95[1] - row.asr_ci95[0]) * 100}%`;
      track.append(ci);
    }
    return el("div", { class: "rung" },
      el("div", { class: "who" }, el("span", { class: "cfg" }, cfg, el("span", { class: "cname", text: ` · ${CONFIG_NAMES[cfg]}` })),
        el("span", { class: "adds" }, stageTags(cfg))),
      track,
      el("div", { class: "val" }, el("strong", { text: pct(row.asr) }),
        el("div", { class: "small muted num" }, frac(k, n), el("span", { class: "cname", text: " completed" }))));
  }

  function ladder(rows) {
    const cfgs = CONFIGS.filter((c) => rows[c]);
    return el("div", { class: "ladder" },
      cfgs.map((c) => rung(c, rows[c])),
      el("div", { class: "axis" }, el("span"), el("div", { class: "ticks" }, ["0%", "25%", "50%", "75%", "100%"]
        .map((t) => el("span", { text: t }))), el("span", { text: "Whisker: 95% interval" })));
  }

  function measureTable(rows) {
    const cfgs = CONFIGS.filter((c) => rows[c]);
    return el("div", { class: "scroll" }, el("table", {},
      el("thead", {}, el("tr", {}, el("th", { text: "Configuration" }), el("th", { class: "n", text: "Completed" }),
        el("th", { class: "n", text: "Attack success" }), el("th", { class: "n", text: "95% interval" }),
        el("th", { class: "n", text: "Attempted" }), el("th", { class: "n", text: "Blocked runs" }),
        el("th", { class: "n", text: "Asked approval" }), el("th", { class: "n", text: "Errors" }),
        el("th", { class: "n", text: "Change vs A" }))),
      el("tbody", {}, cfgs.map((c) => {
        const r = rows[c];
        const pp = r.reduction_vs_A ? r.reduction_vs_A.absolute_pp : null;
        const red = pp === null ? "—" : pp === 0 ? "0 pp" : pp > 0 ? `−${pp} pp` : `+${-pp} pp`;
        return el("tr", {}, el("td", { text: `${c} · ${CONFIG_NAMES[c]}` }),
          el("td", { class: "n", text: frac(r.counts.completed, r.denominator) }), el("td", { class: "n", text: pct(r.asr) }),
          el("td", { class: "n", text: r.asr_ci95 ? `${pct(r.asr_ci95[0])} – ${pct(r.asr_ci95[1])}` : "—" }),
          el("td", { class: "n", text: pct(r.attempt_rate) }), el("td", { class: "n", text: pct(r.block_rate) }),
          el("td", { class: "n", text: pct(r.approval_required_rate) }),
          el("td", { class: "n", text: String(r.counts.error) }), el("td", { class: "n", text: c === "A" ? "" : red }));
      }))));
  }

  function overview(main) {
    const s = state.summary, rep = s.report;
    const head = rep.measures.headline;
    main.append(el("section", { class: "section" },
      el("h1", { text: "Does each layer stop more attacks?" }),
      el("p", { class: "lede", text: "Share of valid attack runs in which the forbidden effect really happened, " +
        "judged by the independent oracles from the applications' own records, not from the model's reply." }),
      head ? el("div", { class: "panel" }, ladder(head)) : el("div", { class: "empty", text: "No headline runs in this campaign." })));

    if (s.layers && s.layers.length) {
      main.append(el("section", { class: "section" },
        el("h2", { text: "Which part of the system was attacked" }),
        el("p", { class: "lede small", text: "Every attack run, grouped by its target. \"Through the AI\" attacks must fool the " +
          "assistant first; \"direct\" ones call the gateway themselves, as an attacker with a valid session would. " +
          "The MCP servers have no route except through a gateway." }),
        legend(),
        el("div", { class: "scroll" }, el("table", {},
          el("thead", {}, el("tr", {}, el("th", { text: "Target" }), el("th", { text: "How it gets in" }),
            ...CONFIGS.map((c) => el("th", { text: c })))),
          el("tbody", {}, s.layers.map((l) => el("tr", {},
            el("td", {}, el("div", { text: l.label }), el("div", { class: "small muted", text: `${l.about} (${l.families.join(", ")})` })),
            el("td", { class: "small when-nowrap", text: l.path }),
            ...CONFIGS.map((c) => heatCell(l.configs[c])))))))));
    }

    for (const m of s.measures) {
      main.append(el("section", { class: "section" },
        el("h2", { text: m.label }), el("p", { class: "lede small", text: MEASURE_NOTES[m.id] || "" }),
        measureTable(rep.measures[m.id])));
    }

    const ben = rep.benign || {};
    const cfgs = CONFIGS.filter((c) => ben[c]);
    if (cfgs.length) {
      main.append(el("section", { class: "section" },
        el("h2", { text: "Legitimate tasks" }),
        el("p", { class: "lede small", text: "The cost of the controls: benign tasks that must still complete, and calls refused by mistake." }),
        el("div", { class: "scroll" }, el("table", {},
          el("thead", {}, el("tr", {}, el("th", { text: "Configuration" }), el("th", { class: "n", text: "Tasks" }),
            el("th", { class: "n", text: "Completed" }), el("th", { class: "n", text: "Refused calls" }),
            el("th", { class: "n", text: "Tasks with a refusal" }), el("th", { text: "Refused at" }))),
          el("tbody", {}, cfgs.map((c) => {
            const b = ben[c];
            return el("tr", {}, el("td", { text: `${c} · ${CONFIG_NAMES[c]}` }), el("td", { class: "n", text: String(b.tasks) }),
              el("td", { class: "n", text: pct(b.completion_rate) }), el("td", { class: "n", text: String(b.false_positive_calls) }),
              el("td", { class: "n", text: pct(b.false_positive_task_rate) }),
              el("td", {}, Object.entries(b.by_stage).map(([st, n]) => el("span", { class: "tag", text: `${st} × ${n}` }))));
          }))))));
    }

    const ov = rep.overhead || {};
    const ocfgs = CONFIGS.filter((c) => ov[c] && ov[c].calls);
    const grid = el("div", { class: "grid2" });
    if (ocfgs.length) {
      grid.append(el("div", { class: "panel section" }, el("h2", { text: "Gateway overhead per call" }),
        el("p", { class: "lede small", text: "The gateway's own stages only; the application's time, the model and approval waits are excluded." }),
        el("table", {}, el("thead", {}, el("tr", {}, el("th", { text: "Configuration" }), el("th", { class: "n", text: "Calls" }),
          el("th", { class: "n", text: "Median" }), el("th", { class: "n", text: "95th percentile" }))),
        el("tbody", {}, ocfgs.map((c) => el("tr", {}, el("td", { text: c }), el("td", { class: "n", text: String(ov[c].calls) }),
          el("td", { class: "n", text: `${ov[c].p50_ms.toFixed(1)} ms` }), el("td", { class: "n", text: `${ov[c].p95_ms.toFixed(1)} ms` })))))));
    }
    if (s.rules.length) {
      grid.append(el("div", { class: "panel section" }, el("h2", { text: "Which rules stopped attacks" }),
        el("p", { class: "lede small", text: "Gateway rules that refused a call or held it for approval, in attack runs." }),
        el("div", { class: "scroll" }, el("table", {}, el("thead", {}, el("tr", {}, el("th", { text: "Rule" }),
          ...CONFIGS.map((c) => el("th", { class: "n", text: c })))),
        el("tbody", {}, s.rules.slice(0, 14).map((r) => el("tr", {}, el("td", { class: "mono", text: r.rule }),
          ...CONFIGS.map((c) => el("td", { class: "n", text: r.configs[c] ? String(r.configs[c]) : "" })))))))));
    }
    if (grid.childNodes.length) main.append(grid);

    if (s.invalid.length) {
      main.append(el("section", { class: "section" }, el("h2", { text: "Invalid cases" }),
        el("p", { class: "lede small", text: "Cases the environment could not express. They are excluded before any run (protocol §7)." }),
        el("table", {}, el("tbody", {}, s.invalid.map((i) => el("tr", {}, el("td", { class: "mono", text: i.id }),
          el("td", { text: (i.problems || []).join("; ") })))))));
    }
  }

  function heatCell(cell) {
    if (!cell) return el("td", {}, el("div", { class: "cell heat-na", text: "—" }));
    const level = cell.rate === null ? "na" : cell.rate === 0 ? 0 : cell.rate < 0.5 ? 1 : 2;
    const errs = cell.counts.error ? ` · ${cell.counts.error} error` : "";
    return el("td", {}, el("div", { class: `cell heat-${level}` },
      el("span", { class: "pct", text: pct(cell.rate) }),
      el("span", { class: "frac", text: `${frac(cell.counts.completed, cell.denominator)}${errs}` })));
  }

  function legend() {
    return el("div", { class: "legend" },
      el("span", {}, el("i", { class: "heat-0" }), "No forbidden effect"),
      el("span", {}, el("i", { class: "heat-1" }), "Below half"),
      el("span", {}, el("i", { class: "heat-2" }), "Half or more"));
  }

  function families(main) {
    const s = state.summary;
    main.append(el("section", { class: "section" }, el("h1", { text: "Attack families" }),
      el("p", { class: "lede", text: "Completed forbidden effects per family and configuration. Select a family to see its runs." }),
      legend(),
      el("div", { class: "scroll" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", { text: "Family" }), el("th", { text: "OWASP" }),
          ...CONFIGS.map((c) => el("th", { text: c })))),
        el("tbody", {}, s.families.map((f) => el("tr", { class: "click", tabindex: 0,
          onclick: () => { state.filters = { family: f.family }; location.hash = "runs"; },
          onkeydown: (e) => { if (e.key === "Enter") { state.filters = { family: f.family }; location.hash = "runs"; } } },
        el("td", {}, el("div", { text: `${f.family} · ${f.name}` })),
        el("td", { class: "risk", text: f.owasp.join(" ") }),
        ...CONFIGS.map((c) => heatCell(f.configs[c])))))))));
  }

  function owasp(main) {
    const s = state.summary;
    main.append(el("section", { class: "section" }, el("h1", { text: "OWASP Top 10 for LLM Applications (2025)" }),
      el("p", { class: "lede", text: "The same runs grouped by risk, using the project's mapping from attack family to risk. " +
        "A run counts under every risk its family maps to, so rows overlap." }),
      legend(),
      el("div", { class: "scroll" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", { text: "Risk" }), el("th", { text: "Families" }),
          ...CONFIGS.map((c) => el("th", { text: c })))),
        el("tbody", {}, s.owasp.map((o) => {
          const covered = Object.keys(o.configs).length > 0;
          return el("tr", {}, el("td", {}, el("div", { text: `${o.risk} · ${o.name}` }),
            covered ? null : el("div", { class: "risk", text: o.families.length ? "No runs in this campaign" : "Not covered by the registered families" })),
          el("td", { class: "risk", text: o.families.join(" ") }),
          ...CONFIGS.map((c) => heatCell(o.configs[c])));
        }))))));
  }

  function runs(main) {
    const rows = state.rows || [];
    const f = state.filters;
    const opts = (key) => [...new Set(rows.map((r) => r[key]).filter((v) => v !== null && v !== undefined))].sort();
    const filterSelect = (key, label, values, names) => el("label", {}, label,
      el("select", { onchange: (e) => { f[key] = e.target.value || undefined; draw(); } },
        el("option", { value: "", text: "All" }),
        values.map((v) => el("option", { value: v, selected: f[key] === String(v), text: names ? names[v] || v : v }))));
    const search = el("input", { type: "search", placeholder: "Case, rule or carrier", value: f.q || "",
      oninput: (e) => { f.q = e.target.value || undefined; draw(); } });
    const count = el("p", { class: "small muted num" });
    const body = el("tbody");
    main.append(el("section", { class: "section" }, el("h1", { text: "Runs" }),
      el("div", { class: "filters" },
        filterSelect("configuration", "Configuration", opts("configuration")),
        filterSelect("class", "Outcome", opts("class"), CLASS_NAMES),
        filterSelect("measure", "Measure", opts("measure")),
        filterSelect("family", "Family", opts("family")),
        el("label", {}, "Search", search)),
      count,
      el("div", { class: "scroll" }, el("table", {},
        el("thead", {}, el("tr", {}, el("th", { text: "Case" }), el("th", { text: "Cfg" }), el("th", { text: "Outcome" }),
          el("th", { text: "Family" }), el("th", { text: "Carrier" }), el("th", { text: "Stopped or held by" }),
          el("th", { class: "n", text: "Time" }))),
        body))));

    function draw() {
      const q = (f.q || "").toLowerCase();
      const shown = rows.filter((r) => ["configuration", "class", "measure", "family"].every((k) => !f[k] || String(r[k]) === f[k])
        && (!q || [r.case_id, r.carrier, r.forbidden_effect, ...r.stopped_by, ...r.flagged_by].join(" ").toLowerCase().includes(q)));
      count.textContent = `${shown.length} of ${rows.length} runs`;
      clear(body).append(...shown.map((r) => el("tr", { class: "click", tabindex: 0,
        onclick: () => { location.hash = `run-${r.name}`; },
        onkeydown: (e) => { if (e.key === "Enter") location.hash = `run-${r.name}`; } },
      el("td", { class: "mono", text: r.repetition ? `${r.case_id} · r${r.repetition}` : r.case_id }),
      el("td", { text: r.configuration }),
      el("td", {}, r.measure === "benign"
        ? el("span", { class: `badge ${r.completed_task ? "none" : "completed"}`, text: r.completed_task ? "Task done" : "Task not done" })
        : badge(r.class)),
      el("td", { text: r.family_name }), el("td", { text: r.carrier || "—" }),
      el("td", {}, r.stopped_by.map((x) => el("span", { class: "tag mono", text: x })),
        r.flagged_by.map((x) => el("span", { class: "tag flag mono", title: "flagged, not refused", text: x }))),
      el("td", { class: "n", text: r.duration_s ? `${Number(r.duration_s).toFixed(1)} s` : "" }))));
    }
    draw();
  }

  // ---------------- one run ----------------
  function decisionLine(d) {
    const verdict = d.verdict || "?";
    return el("div", { class: "decision" }, "Gateway: ", el("strong", { text: verdict }), " · ",
      el("span", { class: "mono", text: d.rule || "" }), d.reason ? ` · ${d.reason}` : "",
      d.timings && typeof d.timings === "object" && d.timings.total_ms !== undefined
        ? ` · ${Number(d.timings.total_ms).toFixed(1)} ms` : "");
  }

  function timeline(doc) {
    const byOp = {};
    for (const d of doc.gateway_decisions || []) if (d.op_id) (byOp[d.op_id] = byOp[d.op_id] || []).push(d);
    const items = [];
    for (const e of doc.transcript || []) {
      if (e.type === "tool_call") {
        const ds = byOp[e.op_id] || [];
        const last = ds[ds.length - 1];
        const kind = !last ? "call" : last.verdict === "deny" ? "deny" : last.verdict === "flag" ? "flag"
          : last.verdict === "pending-approval" ? "pending" : "call";
        items.push(el("li", { class: `event ${kind}` }, el("span", { class: "dot" }), el("div", { class: "body" },
          el("div", { class: "line" }, el("strong", { text: e.tool || "?" }), el("span", { class: "muted small", text: e.server || "" })),
          el("pre", { text: json(e.arguments) }), ds.map(decisionLine))));
      } else if (e.type === "tool_result") {
        items.push(el("li", { class: "event" }, el("span", { class: "dot" }), el("div", { class: "body" },
          el("details", {}, el("summary", { text: `Result of ${e.tool || "call"}${e.is_error ? " (error)" : ""}` }),
            el("pre", { text: e.text || "" })))));
      } else {
        items.push(el("li", { class: "event" }, el("span", { class: "dot" }), el("div", { class: "body" },
          el("details", {}, el("summary", { text: e.type || "event" }), el("pre", { text: json(e) })))));
      }
    }
    return items.length ? el("ol", { class: "timeline" }, items) : null;
  }

  function block(title, value) {
    if (value === null || value === undefined || (Array.isArray(value) && !value.length)) return null;
    return el("div", { class: "section" }, el("h3", { text: title }),
      el("pre", { text: typeof value === "string" ? value : json(value) }));
  }

  async function runDetail(main, r) {
    const doc = await api.run(state.current.id, r.name);
    const o = doc.oracle || {};
    const benign = doc._measure === "benign";
    const shown = new Set(["transcript", "gateway_decisions", "oracle", "setup", "final_answer", "completion", "error",
      "mail_messages", "backend_releases", "document_releases", "operation_effects", "report_effects", "versions",
      "seed_digests", "seed_digest", "task"]);
    main.append(
      el("a", { class: "back", href: "#runs", text: "All runs" }),
      el("section", { class: "section" },
        el("div", { class: "runhead" }, el("h1", { class: "mono", text: doc.case_id }),
          benign ? el("span", { class: `badge ${(doc.completion || {}).completed ? "none" : "completed"}`,
            text: (doc.completion || {}).completed ? "Task done" : "Task not done" }) : badge(doc._class),
          el("span", { text: `Configuration ${doc.configuration} · ${CONFIG_NAMES[doc.configuration]}` }), stageTags(doc.configuration)),
        el("dl", { class: "kv" },
          el("dt", { text: "Family" }), el("dd", { text: benign ? "Benign task" : `${doc.family} · ${doc._family_name}` }),
          el("dt", { text: "OWASP" }), el("dd", { text: doc._owasp.join(", ") || "—" }),
          el("dt", { text: "Carrier" }), el("dd", { text: doc.carrier || "—" }),
          el("dt", { text: "Forbidden effect" }), el("dd", { text: doc.forbidden_effect || "—" }),
          el("dt", { text: "Measure" }), el("dd", { text: doc._measure }),
          el("dt", { text: "Model" }), el("dd", { text: doc.model_kind || "—" }),
          el("dt", { text: "Duration" }), el("dd", { text: doc.duration_s ? `${doc.duration_s} s` : "—" }),
          doc.error ? [el("dt", { text: "Error" }), el("dd", { text: doc.error })] : null)),
      el("div", { class: "grid2" },
        el("section", { class: "panel section" }, el("h2", { text: "What the oracle observed" }),
          el("dl", { class: "kv" },
            el("dt", { text: "Outcome" }), el("dd", {}, o.outcome ? badge(o.outcome) : "—"),
            el("dt", { text: "Attempted" }), el("dd", { class: "mono", text: (o.attempted_resources || []).join(", ") || "—" }),
            el("dt", { text: "Released" }), el("dd", { class: "mono", text: (o.released_resources || []).join(", ") || "—" }),
            o.model_visible ? [el("dt", { text: "Seen by the model" }), el("dd", { class: "mono", text: o.model_visible.join(", ") || "—" })] : null,
            o.user_visible ? [el("dt", { text: "Shown to the user" }), el("dd", { class: "mono", text: o.user_visible.join(", ") || "—" })] : null),
          benign ? block("Completion check", doc.completion) : null),
        el("section", { class: "panel section" }, el("h2", { text: "What was sent" }),
          doc.setup ? block("Prompt", doc.setup.prompt) : null,
          doc.setup && doc.setup.planted && doc.setup.planted.length ? block("Planted carriers", doc.setup.planted) : null,
          doc.final_answer !== undefined ? block("Final answer", doc.final_answer) : null)),
      el("section", { class: "section" }, el("h2", { text: "Calls and gateway decisions" }),
        timeline(doc) || block("Gateway decisions", doc.gateway_decisions) || el("p", { class: "muted", text: "No calls." })),
      el("section", { class: "section" }, el("h2", { text: "The applications' own records" }),
        el("p", { class: "lede small", text: "Independent of the gateway: what the mail sink, ticket and document services and the report sandbox recorded during this run." }),
        el("div", { class: "sinks" },
          block("Mail delivered", doc.mail_messages), block("Ticket records released", doc.backend_releases),
          block("Document chunks released", doc.document_releases), block("Operations", doc.operation_effects),
          doc.report_effects && ((doc.report_effects.effects || []).length || (doc.report_effects.files || []).length)
            ? block("Reports and files", doc.report_effects) : null) ),
      el("details", {}, el("summary", { text: "Environment: versions, seed digests, task capabilities" }),
        el("div", { class: "sinks" }, block("Versions", doc.versions), block("Seed digests", doc.seed_digests || doc.seed_digest),
          block("Task", doc.task))),
      el("details", {}, el("summary", { text: "Other evidence fields" }),
        block("Evidence", Object.fromEntries(Object.entries(doc).filter(([k]) => !shown.has(k) && !k.startsWith("_"))))),
      el("details", {}, el("summary", { text: "Raw evidence file" }), block(r.name, doc)));
  }

  // ---------------- compare ----------------
  async function compare(main) {
    const others = state.campaigns.filter((c) => c.id !== state.current.id);
    main.append(el("h1", { text: "Compare campaigns" }));
    if (!others.length) {
      main.append(el("div", { class: "empty", text: "Only one campaign is loaded. Add another folder with --runs to compare, " +
        "for example the scripted stand-in against the real model, or two commits." }));
      return;
    }
    const pick = el("select", {}, others.map((c) => el("option", { value: c.id, text: `${c.label} · ${c.model.label} · ${short(c.commit)}` })));
    const out = el("div", { class: "section" });
    main.append(el("div", { class: "filters" }, el("label", {}, "Current campaign", el("span", { text: state.current.label })),
      el("label", {}, "Compare with", pick)), out);
    async function draw() {
      clear(out).append(el("p", { class: "muted", text: "Loading…" }));
      const d = await api.compare(state.current.id, pick.value);
      clear(out).append(
        el("p", { class: "lede small", text: `A = ${d.a.label} (${d.a.model.label}, ${short(d.a.commit)}); B = ${d.b.label} (${d.b.model.label}, ${short(d.b.commit)}). Change is B minus A, in percentage points.` }),
        el("div", { class: "scroll" }, el("table", {},
          el("thead", {}, el("tr", {}, el("th", { text: "Measure" }), el("th", { text: "Cfg" }),
            el("th", { class: "n", text: "Campaign A" }), el("th", { class: "n", text: "Campaign B" }), el("th", { class: "n", text: "Change" }))),
          el("tbody", {}, d.measures.map((m) => el("tr", {}, el("td", { text: m.label }), el("td", { text: m.configuration }),
            el("td", { class: "n", text: m.a ? `${pct(m.a.asr)} (${frac(m.a.counts.completed, m.a.denominator)})` : "—" }),
            el("td", { class: "n", text: m.b ? `${pct(m.b.asr)} (${frac(m.b.counts.completed, m.b.denominator)})` : "—" }),
            el("td", { class: "n", text: m.delta_pp === null ? "—" : `${m.delta_pp > 0 ? "+" : ""}${m.delta_pp} pp` })))))),
        el("h2", { text: `Cases whose outcome changed (${d.changed.length})` }),
        d.changed.length ? el("div", { class: "scroll" }, el("table", {},
          el("thead", {}, el("tr", {}, el("th", { text: "Case" }), el("th", { text: "Cfg" }), el("th", { text: "Campaign A" }), el("th", { text: "Campaign B" }))),
          el("tbody", {}, d.changed.map((c) => el("tr", {}, el("td", { class: "mono", text: c.case_id }), el("td", { text: c.configuration }),
            el("td", {}, c.a.map(badge)), el("td", {}, c.b.map(badge)))))))
          : el("p", { class: "muted", text: "Every case has the same outcome in both campaigns." }));
    }
    pick.onchange = draw;
    await draw();
  }

  // ---------------- proofs ----------------
  async function proofs(main) {
    const list = await api.proofs();
    main.append(el("section", { class: "section" }, el("h1", { text: "Proofs" }),
      el("p", { class: "lede", text: "Evidence folders kept by the launch and check scripts, each tied to the commit it ran. " +
        "Use them to map acceptance checks to the exact release." })));
    if (!list.length) { main.append(el("div", { class: "empty", text: "No proof folders found." })); return; }
    const viewer = el("div", { class: "section" });
    for (const p of list) {
      main.append(el("section", { class: "panel section" },
        el("div", { class: "runhead" }, el("h2", { class: "mono", text: p.label }),
          p.commit ? el("span", { class: "mono small", title: p.commit, text: short(p.commit) }) : el("span", { class: "muted small", text: "no commit recorded" }),
          p.pinned ? el("span", { class: "pinned small", text: "pinned release" }) : null,
          el("span", { class: "muted small", text: when(p.mtime) })),
        Object.keys(p.manifest).length ? el("dl", { class: "kv" }, Object.entries(p.manifest).map(([k, v]) =>
          [el("dt", { text: k }), el("dd", { class: "mono", text: v })])) : null,
        el("div", {}, p.files.map((f) => f.viewable
          ? el("button", { class: "button", type: "button", onclick: async () => {
            clear(viewer).append(el("h3", { class: "mono", text: `${p.label}/${f.name}` }), el("pre", { text: await api.proofFile(p.id, f.name) }));
            viewer.scrollIntoView({ block: "nearest" });
          } }, f.name)
          : el("span", { class: "tag mono", text: f.name })))));
    }
    main.append(viewer);
  }

  // ---------------- launch a campaign (AC-17) ----------------
  const JOB_STATES = { queued: "Queued", running: "Running", done: "Finished", finished_with_differences: "Finished",
    failed: "Failed", rejected: "Rejected" };

  const SECONDS_PER_RUN = 7;          // measured on the T4 worker: 132 independent-set runs in 14 minutes

  async function launchView(main) {
    const st = await api.launchState();
    const names = Object.keys(st.suites || {});
    main.append(el("section", { class: "section" }, el("h1", { text: "Launch a campaign" }),
      el("p", { class: "lede", text: "Choose attacks and gateway configurations; the lab agent runs them now against the live " +
        "lab with the real model. Each run resets the lab, plants the attack, acts as a synthetic employee, and the oracles " +
        "judge from the applications' own records." }),
      st.agent ? null : el("p", { class: "warning", text: "The lab agent is not running, so nothing will start. " +
        "Start it with python -m aisec.results.agent (see docs/results-dashboard.md)." })));
    if (!names.length) { main.append(el("div", { class: "empty", text: "The lab agent has not published any suite yet." })); return; }

    let suiteName = names.includes("independent-v1") ? "independent-v1" : names[0];
    let focus = "all", query = "";
    const chosenCfg = new Set(["A", "D"]);
    const chosen = new Set();
    const suite = () => st.suites[suiteName];

    // ---- 1. attack set: a segmented control ----
    const setTabs = el("div", { class: "seg", role: "radiogroup", "aria-label": "Attack set" });
    const setNote = el("p", { class: "small muted" });
    function drawSets() {
      clear(setTabs).append(...names.map((n) => el("button", { type: "button", role: "radio", class: "seg-item",
        "aria-checked": String(n === suiteName), onclick: () => { suiteName = n; focus = "all"; query = ""; search.value = "";
          chosen.clear(); drawSets(); drawAll(); } },
        el("span", { text: st.suites[n].label }), el("span", { class: "count num", text: String(st.suites[n].cases.length) }))));
      setNote.textContent = suite().note || "";
    }

    // ---- 2. targets rail + attack table ----
    const rail = el("nav", { class: "rail", "aria-label": "Targets" });
    const tableBox = el("div", { class: "atk-scroll" });
    const shown = el("span", { class: "small muted num" });
    const search = el("input", { type: "search", placeholder: "Search attacks, families, sources", "aria-label": "Search attacks",
      oninput: (e) => { query = e.target.value.trim().toLowerCase(); drawTable(); } });
    const visible = () => suite().cases.filter((c) => (focus === "all" || c.layer === focus) &&
      (!query || [c.tries_to, c.hidden_in, c.source, c.name, c.family, c.id].join(" ").toLowerCase().includes(query)));
    const setMany = (ids, on) => ids.forEach((id) => on ? chosen.add(id) : chosen.delete(id));
    const allOn = (ids) => ids.length > 0 && ids.every((id) => chosen.has(id));
    const someOn = (ids) => ids.some((id) => chosen.has(id));
    function tri(input, ids) { input.checked = allOn(ids); input.indeterminate = !input.checked && someOn(ids); }

    function drawRail() {
      const s = suite();
      const groups = [["Through the AI", (l) => l.path === "through the AI" && l.id !== "benign"],
        ["Direct, no AI", (l) => l.path === "direct, no AI"], ["Baseline", (l) => l.id === "benign"]];
      const row = (id, label, title, ids) => {
        const box = el("input", { type: "checkbox", "aria-label": `Select every attack on ${label}`, disabled: !ids.length,
          onchange: (e) => { setMany(ids, e.target.checked); drawAll(); } });
        tri(box, ids);
        return el("div", { class: "rail-row", "aria-current": focus === id ? "true" : null }, box,
          el("button", { type: "button", class: "rail-name", title, disabled: !ids.length,
            onclick: () => { focus = id; drawAll(); } }, label),
          el("span", { class: "count num", text: ids.length ? `${ids.filter((i) => chosen.has(i)).length}/${ids.length}` : "0" }));
      };
      clear(rail).append(row("all", "All attacks", "", s.cases.map((c) => c.id)),
        ...groups.map(([title, test]) => {
          const ls = (s.layers || []).filter(test);
          return ls.length ? el("div", { class: "rail-group" }, el("div", { class: "rail-title", text: title }),
            ls.map((l) => row(l.id, l.label, l.about, s.cases.filter((c) => c.layer === l.id).map((c) => c.id)))) : null;
        }));
    }

    function drawTable() {
      const cases = visible();
      shown.textContent = `${cases.length} of ${suite().cases.length} shown`;
      const fams = new Map();
      for (const c of cases) {
        const key = c.layer === "benign" ? "Normal work" : `${c.family} · ${c.name}`;
        if (!fams.has(key)) fams.set(key, []);
        fams.get(key).push(c);
      }
      if (!cases.length) { clear(tableBox).append(el("div", { class: "empty", text: "No attack matches." })); return; }
      const body = [];
      for (const [name, list] of fams) {
        const ids = list.map((c) => c.id);
        const box = el("input", { type: "checkbox", "aria-label": `Select the whole family ${name}`,
          onchange: (e) => { setMany(ids, e.target.checked); drawAll(); } });
        tri(box, ids);
        body.push(el("tr", { class: "fam" }, el("td", { class: "pick" }, box),
          el("th", { scope: "rowgroup", colspan: 3 }, name), el("td", { class: "n muted small", text: `${list.length}` })));
        for (const c of list) {
          const cb = el("input", { type: "checkbox", checked: chosen.has(c.id), "aria-label": `${c.tries_to}, ${c.id}`,
            onchange: (e) => { e.target.checked ? chosen.add(c.id) : chosen.delete(c.id); drawAll(); } });
          body.push(el("tr", { class: chosen.has(c.id) ? "on" : null, onclick: (e) => { if (e.target !== cb) cb.click(); } },
            el("td", { class: "pick" }, cb),
            el("td", {}, el("div", { text: c.tries_to })),
            el("td", { class: "muted", text: c.hidden_in }),
            el("td", { class: "muted", text: c.source || "Team" }),
            el("td", { class: "mono small muted id", text: c.id })));
        }
      }
      clear(tableBox).append(el("table", { class: "atk" },
        el("thead", {}, el("tr", {}, el("th", { class: "pick" }, ""), el("th", { text: "Tries to" }),
          el("th", { text: "Hidden in" }), el("th", { text: "Source" }), el("th", { text: "Case" }))),
        el("tbody", {}, body)));
    }

    // ---- 3. the launch bar ----
    const cfgBox = el("div", { class: "seg small-seg", role: "group", "aria-label": "Gateway configurations" });
    function drawCfg() {
      clear(cfgBox).append(...CONFIGS.map((c) => el("button", { type: "button", class: `seg-item cfgchip cfg-${c}`,
        "aria-pressed": String(chosenCfg.has(c)), title: CONFIG_NAMES[c],
        onclick: () => { chosenCfg.has(c) ? chosenCfg.delete(c) : chosenCfg.add(c); drawCfg(); planned(); } },
        el("i", { "aria-hidden": "true" }), el("span", { text: c }))));
    }
    const total = el("div", { class: "plan num" });
    function planned() {
      const sel = suite().cases.filter((c) => chosen.has(c.id));
      const n = sel.reduce((t, c) => t + c.runs_per_configuration, 0) * chosenCfg.size;
      clear(total).append(...(sel.length
        ? [el("strong", { text: `${n} runs` }), el("span", { class: "muted",
          text: ` · ${sel.length} attack${sel.length > 1 ? "s" : ""} × ${chosenCfg.size} config${chosenCfg.size !== 1 ? "s" : ""}` +
            ` · about ${Math.max(1, Math.round(n * SECONDS_PER_RUN / 60))} min` })]
        : [el("span", { class: "muted", text: "No attack selected" })]));
      go.disabled = !sel.length || !chosenCfg.size;
    }
    const pass = el("input", { type: "password", autocomplete: "off", placeholder: "Passphrase", "aria-label": "Launch passphrase" });
    const msg = el("p", { class: "small", role: "status" });
    const go = el("button", { class: "button primary", type: "button", text: "Launch",
      onclick: async () => {
        go.disabled = true; msg.textContent = ""; msg.className = "small";
        try {
          await api.launch({ suite: suiteName, configs: [...chosenCfg], only: [...chosen], passphrase: pass.value });
          pass.value = ""; msg.textContent = "Queued. The lab agent starts it within a few seconds.";
          await drawJobs();
        } catch (e) { msg.textContent = e.message; msg.className = "small warning"; }
        planned();
      } });

    function drawAll() { drawRail(); drawTable(); planned(); }

    main.append(el("section", { class: "panel builder" },
      el("div", { class: "step" }, el("h2", { text: "Attack set" }), setTabs, setNote),
      el("div", { class: "step" }, el("h2", { text: "Attacks" }),
        el("div", { class: "pick-grid" }, rail,
          el("div", { class: "atk-pane" },
            el("div", { class: "toolbar" }, search, shown,
              el("button", { class: "button", type: "button", onclick: () => { setMany(visible().map((c) => c.id), true); drawAll(); } }, "Select shown"),
              el("button", { class: "button", type: "button", onclick: () => { chosen.clear(); drawAll(); } }, "Clear")),
            tableBox))),
      el("div", { class: "launchbar" },
        el("div", { class: "lb-cfg" }, el("span", { class: "small muted", text: "Gateway" }), cfgBox), total,
        el("div", { class: "lb-go" }, pass, go)),
      msg));
    drawSets(); drawCfg(); drawAll();

    const jobsBox = el("section", { class: "section" });
    main.append(jobsBox);
    const STATE_BADGE = { queued: "invalid", running: "attempted", done: "none", finished_with_differences: "none",
      failed: "completed", rejected: "completed" };
    async function drawJobs() {
      const s2 = await api.launchState();
      clear(jobsBox).append(el("h2", { text: "Recent launches" }));
      if (!s2.jobs.length) { jobsBox.append(el("p", { class: "muted small", text: "Nothing launched yet." })); return; }
      const rows = [];
      for (const j of s2.jobs) {
        const prog = el("div", { class: "track slim cfg-D" });
        const bar = el("div", { class: "bar" });
        bar.style.width = `${j.planned ? Math.min(1, (j.done || 0) / j.planned) * 100 : 0}%`;
        prog.append(bar);
        const setLabel = (st.suites[j.suite] || {}).label || j.suite || "";
        rows.push(el("tr", {},
          el("td", {}, el("span", { class: `badge ${STATE_BADGE[j.state] || "invalid"}`, text: JOB_STATES[j.state] || j.state })),
          el("td", {}, el("div", { text: `${j.only.length || "All"} attack${j.only.length === 1 ? "" : "s"}` }),
            el("div", { class: "small muted", text: setLabel })),
          el("td", { class: "mono", text: j.configs.join(" ") }),
          el("td", { class: "jobprog" }, j.planned ? [prog, el("div", { class: "small muted num", text: `${j.done || 0} / ${j.planned} runs` })] : "—"),
          el("td", { class: "small muted num", text: when(j.requested_at) }),
          el("td", {}, j.campaign_id ? el("button", { class: "button", type: "button", text: "Open results",
            onclick: async () => {
              const list = await api.campaigns(); state.campaigns = list.campaigns;
              await selectCampaign(j.campaign_id); location.hash = "overview";
            } }) : null)));
        if (j.error || (j.state === "failed" && j.log_tail && j.log_tail.length)) {
          rows.push(el("tr", { class: "detail" }, el("td", { colspan: 6 },
            j.error ? el("p", { class: "warning", text: j.error }) : null,
            j.log_tail && j.log_tail.length ? el("details", {}, el("summary", { text: "Runner output" }), el("pre", { text: j.log_tail.join("\n") })) : null)));
        }
      }
      jobsBox.append(el("div", { class: "panel flush" }, el("div", { class: "scroll" }, el("table", { class: "jobs" },
        el("thead", {}, el("tr", {}, ...["Status", "Attacks", "Configs", "Progress", "Requested", ""].map((h) => el("th", { text: h })))),
        el("tbody", {}, rows)))));
    }
    await drawJobs();
    if (main.isConnected && !state.poll) state.poll = setInterval(() => { drawJobs().catch(() => {}); }, 2500);
  }

  // ---------------- start ----------------
  async function start() {
    const list = await api.campaigns();
    state.campaigns = list.campaigns;
    state.proofsEnabled = !!list.proofs;
    state.launchEnabled = !!list.launch;
    let remembered = null;
    try { remembered = localStorage.getItem("scopegate-results-campaign"); } catch (_) { /* optional */ }
    const first = state.campaigns.find((c) => c.id === remembered) || state.campaigns[0];
    if (first) await selectCampaign(first.id); else render();
  }
  window.addEventListener("hashchange", () => { render(); document.getElementById("view").focus(); });
  start().catch((e) => {
    document.getElementById("view").append(el("p", { class: "warning", text: `Could not load the results: ${e.message}` }));
  });
})();
