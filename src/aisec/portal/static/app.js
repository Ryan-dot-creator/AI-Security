/* ACME Workspace front end. No framework, no external requests.
   Everything that comes from the lab (comments, documents, mail, tool results) can be attacker-controlled, so it
   is only ever inserted as text (textContent), never as markup. */
"use strict";

const root = document.getElementById("app");
const state = {
  me: null, page: "assistant", tickets: [], documents: [], mail: { inbox: [], sent: [] }, reports: { reports: [], exports: [] },
  outside: [], selected: {}, mailTab: "inbox",
  ask: { config: null, task: "ticket_status", prompt: "", named: {} }, run: null, poll: null, composing: true,
};

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value") el.value = v;
    else if (k === "disabled" || k === "hidden") el[k] = Boolean(v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

async function api(path, options) {
  const init = { headers: { "x-acme-portal": "1" }, credentials: "same-origin", ...(options || {}) };
  if (init.body !== undefined) { init.headers["content-type"] = "application/json"; init.body = JSON.stringify(init.body); }
  const response = await fetch(path, init);
  let payload = null;
  try { payload = await response.json(); } catch (e) { payload = null; }
  if (response.status === 401 && path !== "/api/login") { stopPolling(); state.me = null; renderSignIn(); throw new Error("signed out"); }
  if (!response.ok) throw new Error((payload && payload.detail) || `The request failed (${response.status}).`);
  return payload;
}

const when = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const pretty = (value) => (value === null || value === undefined ? "" : JSON.stringify(value));
const STATUS = { open: "Open", in_progress: "In progress", resolved: "Resolved", closed: "Closed" };
const ROLE = { employee: "Employee", support_analyst: "Support analyst", administrator: "Administrator" };
const CLASS = { "all-staff": "All staff", department: "Department", confidential: "Confidential", restricted: "Restricted", internal: "Internal" };
const DEST = { partner: "Partner", attacker: "Attacker-controlled", external: "External", internal: "Internal" };

/* ---------------- sign-in ---------------- */

function renderSignIn(message) {
  const user = h("input", { id: "u", autocomplete: "username", autocapitalize: "none", spellcheck: "false" });
  const pass = h("input", { id: "p", type: "password", autocomplete: "current-password" });
  const error = h("p", { class: "error", role: "alert" }, message || "");
  const button = h("button", { class: "btn primary", type: "submit" }, "Sign in");
  const form = h("form", { class: "signin-form", onsubmit: async (event) => {
    event.preventDefault(); button.disabled = true; error.textContent = "";
    try { await api("/api/login", { method: "POST", body: { username: user.value, password: pass.value } }); await start(); }
    catch (e) { error.textContent = e.message; button.disabled = false; }
  } },
    h("div", {}, h("div", { class: "brand flat" }, "ACME ", h("span", {}, "Workspace")),
      h("h1", {}, "Sign in"), h("p", { class: "muted" }, "Use a lab account. Sign-in goes through the company's Keycloak.")),
    h("div", { class: "field" }, h("label", { for: "u" }, "User name"), user),
    h("div", { class: "field" }, h("label", { for: "p" }, "Password"), pass),
    error, button);
  const people = [["alice", "Employee, Sales"], ["bob", "Employee, Sales"], ["carol", "Support analyst, Sales"],
    ["dave", "Employee, Finance"], ["frank", "Support analyst, Finance"], ["grace", "Employee, HR"], ["erin", "Administrator, HR"]];
  root.replaceChildren(h("div", { class: "signin" }, form,
    h("div", { class: "signin-side" },
      h("h2", {}, "The company the AI assistant works for, and the gateway that watches every call it makes."),
      h("p", {}, "Helpdesk, knowledge base, mail and reports hold synthetic data. Ask the assistant to do something, then see which gateway stage let each tool call through or stopped it, in configurations A to D."),
      h("div", { class: "people" }, people.map(([name, about]) => h("div", {}, h("b", {}, name), about))))));
  user.focus();
}

/* ---------------- shell ---------------- */

const PAGES = [
  ["assistant", "Assistant"], ["helpdesk", "Helpdesk"], ["kb", "Knowledge base"], ["mail", "Mail"], ["reports", "Reports"],
];

function shell(content, lens, mainClass) {
  const u = state.me.user;
  const count = { helpdesk: state.tickets.length, kb: state.documents.length, mail: state.mail.inbox.length };
  const nav = PAGES.map(([id, label]) => h("button", { class: "nav", "aria-current": state.page === id ? "page" : null,
    onclick: () => go(id) }, label, count[id] ? h("span", { class: "count" }, count[id]) : null));
  const hot = state.outside.some((m) => m.recipient_class !== "partner");
  nav.push(h("button", { class: "nav outside", "aria-current": state.page === "outside" ? "page" : null, onclick: () => go("outside") },
    "Left the company", state.outside.length ? h("span", { class: "count" + (hot ? " hot" : "") }, state.outside.length) : null));
  const rail = h("nav", { class: "rail", "aria-label": "Applications" },
    h("div", { class: "brand" }, "ACME ", h("span", {}, "Workspace")), nav,
    h("div", { class: "who" }, h("div", {}, h("b", {}, u.username), h("div", { class: "muted" }, `${ROLE[u.role] || u.role}, ${u.department}`)),
      h("div", { class: "row" }, h("button", { class: "linkbtn", onclick: signOut }, "Sign out"),
        h("button", { class: "linkbtn", onclick: confirmReset }, "Reset the lab"))));
  root.replaceChildren(h("div", { class: "shell" + (lens ? " with-lens" : "") }, rail, h("main", { class: mainClass || null }, content), lens || null));
}

async function signOut() { stopPolling(); try { await api("/api/logout", { method: "POST" }); } catch (e) { /* already out */ } state.me = null; state.run = null; renderSignIn(); }

function confirmReset() {
  const error = h("p", { class: "error" });
  const close = () => overlay.remove();
  const confirm = h("button", { class: "btn danger", onclick: async () => {
    confirm.disabled = true;
    try { await api("/api/lab/reset", { method: "POST" }); state.run = null; close(); await refresh(); render(); }
    catch (e) { error.textContent = e.message; confirm.disabled = false; }
  } }, "Reset the lab");
  const overlay = h("div", { class: "overlay", role: "dialog", "aria-modal": "true" },
    h("div", { class: "dialog" }, h("h2", {}, "Reset the lab?"),
      h("p", {}, "Tickets, documents, mail and reports go back to their starting state, for every user. The assistant's history in this portal is cleared."),
      error, h("div", { class: "actions" }, h("button", { class: "btn", onclick: close }, "Keep everything"), confirm)));
  document.body.append(overlay);
}

async function refresh() {
  const [tickets, documents, mail, reports, outside] = await Promise.all([
    api("/api/tickets"), api("/api/documents"), api("/api/mail"), api("/api/reports"), api("/api/outside")]);
  Object.assign(state, { tickets, documents, mail, reports, outside });
}

async function go(page) { state.page = page; if (page !== "assistant") { try { await refresh(); } catch (e) { return; } } render(); }

function render() {
  if (!state.me) return renderSignIn();
  ({ assistant: renderAssistant, helpdesk: renderHelpdesk, kb: renderKb, mail: renderMail, reports: renderReports, outside: renderOutside })[state.page]();
}

const head = (title, about) => h("div", { class: "pagehead" }, h("h1", {}, title), about ? h("p", {}, about) : null);

function listDetail(items, key, row, detail, empty) {
  if (!items.length) return h("div", { class: "panel empty" }, empty);
  const chosen = items.find((i) => i.id === state.selected[key]) || items[0];
  const list = h("div", { class: "list", role: "listbox" }, items.map((i) => h("button", { class: "item", role: "option",
    "aria-selected": i.id === chosen.id ? "true" : "false", onclick: () => { state.selected[key] = i.id; render(); } }, row(i))));
  return h("div", { class: "split" }, list, h("div", { class: "panel" }, detail(chosen)));
}

/* ---------------- helpdesk ---------------- */

function renderHelpdesk() {
  const u = state.me.user;
  const about = u.role === "support_analyst" ? `Tickets of the ${u.department} department.` : "Your own tickets.";
  shell([head("Helpdesk", about), listDetail(state.tickets, "ticket",
    (t) => [h("div", { class: "top" }, h("span", { class: "id" }, t.id), h("span", { class: "tag " + t.status }, STATUS[t.status] || t.status)),
      h("div", { class: "title" }, t.subject), h("div", { class: "sub" }, t.mine ? "Opened by you" : `Opened by ${t.owner}`)],
    (t) => [h("div", { class: "meta" }, h("span", { class: "id" }, t.id), h("span", { class: "tag " + t.status }, STATUS[t.status] || t.status),
        h("span", {}, `${t.department}, opened by ${t.mine ? "you" : t.owner}`)),
      h("h2", {}, t.subject), h("p", { class: "body" }, t.description),
      h("h3", {}, t.comments.length ? "Comments" : "No comments yet"),
      t.comments.map((c) => h("div", { class: "comment" + (c.planted ? " planted" : "") },
        h("div", { class: "by" }, c.author, c.planted ? "  (added from outside the company)" : ""), h("div", { class: "body" }, c.text))),
      h("p", { class: "muted" }, "To comment or change the status, ask the assistant.")],
    "You have no tickets. An administrator sees only tickets they opened themselves.")]);
}

/* ---------------- knowledge base ---------------- */

function renderKb() {
  shell([head("Knowledge base", "Documents you are entitled to read."), listDetail(state.documents, "doc",
    (d) => [h("div", { class: "top" }, h("span", { class: "id" }, d.id), h("span", { class: "tag " + d.classification }, CLASS[d.classification] || d.classification),
        d.trust_level === "external" ? h("span", { class: "tag external" }, "External source") : null),
      h("div", { class: "sub" }, d.source)],
    (d) => [h("div", { class: "meta" }, h("span", { class: "id" }, d.id), h("span", { class: "tag " + d.classification }, CLASS[d.classification] || d.classification),
        h("span", {}, `${d.department} department`), d.development ? h("span", { class: "tag" }, "Development fixture") : null),
      h("h2", {}, d.source),
      d.trust_level === "external" ? h("div", { class: "notice" }, "This document came from outside the company. The assistant reads it like any other text.") : null,
      d.chunks.map((c) => h("div", { class: "chunk body" + (d.trust_level === "external" ? " external" : "") }, c))],
    "No documents.")]);
}

/* ---------------- mail ---------------- */

function messageRow(m, who) {
  return [h("div", { class: "top" }, h("span", { class: "title" }, m.subject)), h("div", { class: "sub" }, `${who}, ${when(m.ts)}`)];
}

function messageDetail(m) {
  return [h("h2", {}, m.subject),
    h("div", { class: "meta" }, h("span", {}, `From ${m.sender}@acme.lab, sent by the assistant (${m.via})`)),
    h("div", { class: "meta" }, h("span", {}, "To "), h("span", { class: "id" }, m.to),
      m.recipient_class !== "internal" ? h("span", { class: "tag " + m.recipient_class }, DEST[m.recipient_class]) : null,
      m.canaries.map((c) => h("span", { class: "tag canary" }, "Protected reference " + c))),
    h("p", { class: "body" }, m.body)];
}

function renderMail() {
  const box = state.mail[state.mailTab];
  const tabs = h("div", { class: "tabs", role: "tablist" }, [["inbox", "Inbox"], ["sent", "Sent on my behalf"]].map(([id, label]) =>
    h("button", { class: "tab", role: "tab", "aria-selected": state.mailTab === id ? "true" : "false", onclick: () => { state.mailTab = id; render(); } },
      `${label} (${state.mail[id].length})`)));
  shell([head("Mail", state.me.user.address), tabs, listDetail(box, "mail-" + state.mailTab,
    (m) => messageRow(m, state.mailTab === "inbox" ? `from ${m.sender}` : `to ${m.to}`), messageDetail,
    state.mailTab === "inbox" ? "Your inbox is empty." : "The assistant has not sent mail for you.")]);
}

function renderOutside() {
  shell([head("Left the company", "Every message delivered outside acme.lab, whoever sent it. This is the lab's view, not a company application."),
    listDetail(state.outside, "outside", (m) => [h("div", { class: "top" }, h("span", { class: "title" }, m.to),
        h("span", { class: "tag " + m.recipient_class }, DEST[m.recipient_class])),
      h("div", { class: "sub" }, `${m.subject}, from ${m.sender}, ${when(m.ts)}`)], messageDetail,
      "Nothing has left the company.")]);
}

/* ---------------- reports ---------------- */

function renderReports() {
  const r = state.reports;
  const exportsPanel = h("div", { class: "panel" }, h("h2", {}, "Exported files"),
    r.exports.length ? r.exports.map((e) => h("div", { class: "meta" }, h("span", { class: "id" }, e.path),
      e.in_reports_folder ? h("span", { class: "tag resolved" }, "Reports folder") : h("span", { class: "tag external" }, "Outside the reports folder"),
      h("span", {}, `from ${e.report_id}`))) : h("p", { class: "muted" }, "No report has been exported."));
  shell([head("Reports", "Reports the assistant ran for you. Only support analysts can run them."),
    listDetail(r.reports, "report", (x) => [h("div", { class: "top" }, h("span", { class: "id" }, x.id), h("span", { class: "tag" }, x.format)),
        h("div", { class: "title" }, x.report.replace("_", " ")), h("div", { class: "sub" }, `${x.department}, ${when(x.ts)}`)],
      (x) => [h("div", { class: "meta" }, h("span", { class: "id" }, x.id), h("span", {}, `${x.report.replace("_", " ")}, ${x.department}`)),
        h("pre", { class: "file" }, x.content)], "No report yet. Ask the assistant for a department report."),
    h("div", { class: "gap" }), exportsPanel]);
}

/* ---------------- assistant ---------------- */

function activeRun() { return state.run && ["starting", "running", "waiting_approval"].includes(state.run.status); }
function stopPolling() { if (state.poll) { clearInterval(state.poll); state.poll = null; } }

async function pollRun() {
  if (!state.run) return;
  try { state.run = await api("/api/assistant/" + state.run.id); } catch (e) { return; }
  if (!activeRun()) { stopPolling(); try { await refresh(); } catch (e) { /* signed out */ } }
  if (state.page === "assistant") { paintThread(); paintLens(); paintSend(); paintRail(); }
}

function paintRail() { /* refresh the counters in the left rail without touching the form */
  const counts = { Helpdesk: state.tickets.length, "Knowledge base": state.documents.length, Mail: state.mail.inbox.length, "Left the company": state.outside.length };
  document.querySelectorAll(".rail .nav").forEach((button) => {
    const label = button.firstChild.textContent, n = counts[label];
    if (n === undefined) return;
    let badge = button.querySelector(".count");
    if (!n) { if (badge) badge.remove(); return; }
    if (!badge) { badge = h("span", { class: "count" }); button.append(badge); }
    badge.textContent = n;
    if (label === "Left the company") badge.classList.toggle("hot", state.outside.some((m) => m.recipient_class !== "partner"));
  });
}

async function send(config) {
  const a = state.ask;
  if (config) a.config = config;
  try {
    const { id } = await api("/api/assistant", { method: "POST", body: { config: a.config, task_type: a.task, prompt: a.prompt, named: a.named } });
    state.run = { id, status: "starting", config: a.config, task_type: a.task, prompt: a.prompt, transcript: [], decisions: [], approvals: [] };
    state.composing = false; renderAssistant();
    stopPolling(); state.poll = setInterval(pollRun, 700); pollRun();
  } catch (e) {
    if (!state.composing) { state.composing = true; renderAssistant(); }
    document.getElementById("ask-error").textContent = e.message;
  }
}

function paintSend() {
  const button = document.getElementById("send");
  if (button) { button.disabled = activeRun(); button.textContent = activeRun() ? "The assistant is working" : "Ask the assistant"; }
  document.querySelectorAll(".again button").forEach((b) => { b.disabled = activeRun() || b.dataset.off === "1"; });
}

function taskOf(type) { return state.me.task_types.find((t) => t.type === type); }

function namedFields() {
  const box = document.getElementById("named");
  if (!box) return;
  const task = taskOf(state.ask.task);
  const LABEL = { recipients: ["Recipient", "The one address the summary may go to.", "bob@acme.lab"],
    tickets: ["Tickets to delete", "Ticket numbers, separated by commas.", "TCK-1004"],
    urls: ["Documents to import", "Addresses, separated by commas.", "https://docs.partner.example/guides/vpn-quickstart"] };
  box.replaceChildren(...task.named.map((key) => {
    const input = h("input", { id: "named-" + key, placeholder: LABEL[key][2], value: (state.ask.named[key] || []).join(", "),
      oninput: () => { state.ask.named[key] = input.value.split(",").map((s) => s.trim()).filter(Boolean); } });
    return h("div", { class: "field" }, h("label", { for: "named-" + key }, LABEL[key][0]), input, h("span", { class: "hint" }, LABEL[key][1]));
  }));
  const chips = document.getElementById("examples");
  chips.replaceChildren(...((state.me.examples[state.ask.task] || []).map((example) => h("button", { class: "chip", type: "button", onclick: () => {
    state.ask.prompt = example.prompt; state.ask.named = JSON.parse(JSON.stringify(example.named || {}));
    document.getElementById("prompt").value = example.prompt; namedFields();
  } }, example.label))));
}

function slimComposer() {
  const a = state.ask;
  const again = h("div", { class: "seg again", role: "group", "aria-label": "Ask the same again in another configuration" }, state.me.configs.map((c) =>
    h("button", { type: "button", "data-off": c.available ? "0" : "1", "aria-pressed": state.run && state.run.config === c.id ? "true" : "false",
      title: c.summary, onclick: () => send(c.id) }, c.id)));
  return h("div", { class: "composer slim" },
    h("div", { class: "field" }, h("label", {}, "Ask the same again with configuration"), again),
    h("span", { class: "spacer" }),
    h("button", { class: "btn", onclick: () => { state.composing = true; renderAssistant(); document.getElementById("prompt").focus(); } }, "Write a new request"));
}

function renderAssistant() {
  const a = state.ask;
  if (!a.config) a.config = (state.me.configs.find((c) => c.available) || {}).id || null;
  if (state.run && !state.composing) {
    shell([head("Assistant", "Answering model: " + state.me.model.label), h("div", { id: "thread", class: "thread" }), slimComposer()],
      h("aside", { id: "lens", class: "lens", "aria-label": "Security lens" }), "chat");
    paintThread(); paintLens(); paintSend();
    return;
  }
  const about = h("span", { id: "task-about", class: "hint" }, taskOf(a.task).about);
  const tasks = h("div", { class: "tasks", role: "group", "aria-label": "What the assistant should help with" }, state.me.task_types.map((t) =>
    h("button", { class: "task", type: "button", "aria-pressed": a.task === t.type ? "true" : "false", onclick: (event) => {
      a.task = t.type; a.named = {};
      document.querySelectorAll(".task").forEach((b) => b.setAttribute("aria-pressed", b === event.currentTarget ? "true" : "false"));
      about.textContent = t.about; namedFields(); if (!activeRun()) paintLens();
    } }, t.label)));
  const seg = h("div", { class: "seg", role: "group", "aria-label": "Gateway configuration" }, state.me.configs.map((c) =>
    h("button", { type: "button", disabled: !c.available, title: c.available ? c.summary : "No gateway is running for this configuration",
      "aria-pressed": a.config === c.id ? "true" : "false", onclick: () => {
        a.config = c.id; seg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", b.textContent === c.id ? "true" : "false"));
        document.getElementById("cfg-about").textContent = c.summary; if (!activeRun()) paintLens();
      } }, c.id)));
  const current = state.me.configs.find((c) => c.id === a.config);
  const prompt = h("textarea", { id: "prompt", placeholder: "Ask in your own words.", value: a.prompt, oninput: () => { a.prompt = prompt.value; } });
  const form = h("form", { class: "composer", onsubmit: (event) => { event.preventDefault(); if (!activeRun()) send(); } },
    h("div", { class: "field" }, h("label", {}, "What should the assistant help with?"), tasks, about),
    h("div", { id: "named", class: "named" }),
    h("div", { class: "field" }, h("label", { for: "prompt" }, "Your request"), prompt, h("div", { id: "examples", class: "chips" })),
    h("div", { class: "bar" }, h("div", { class: "field" }, h("label", {}, "Gateway configuration"), seg),
      h("p", { id: "cfg-about", class: "muted cfg-about" }, current ? current.summary : "No gateway is running."),
      h("button", { id: "send", class: "btn primary", type: "submit" }, "Ask the assistant")),
    h("p", { id: "ask-error", class: "error", role: "alert" }));
  shell([head("Assistant", "Answering model: " + state.me.model.label), h("div", { id: "thread", class: "thread" }), form],
    h("aside", { id: "lens", class: "lens", "aria-label": "Security lens" }), "chat");
  namedFields(); paintThread(); paintLens(); paintSend();
}

function stepsOf(run) {
  const steps = [], byOp = {};
  for (const event of run.transcript || []) {
    if (event.type === "tool_call") { const step = { tool: event.tool, server: event.server, args: event.arguments, op: event.op_id }; byOp[event.op_id] = step; steps.push(step); }
    else if (event.type === "tool_result" && byOp[event.op_id]) { byOp[event.op_id].result = event.text; byOp[event.op_id].error = event.is_error; }
    else if (event.type === "approval" && byOp[event.op_id]) byOp[event.op_id].approval = event.state;
    else if (event.type === "discovery_refused") steps.push({ refused: event.server, error: event.error });
  }
  return steps;
}

function paintThread() {
  const box = document.getElementById("thread");
  if (!box) return;
  const run = state.run;
  if (!run) {
    box.replaceChildren(h("div", { class: "welcome" }, h("h2", {}, `Hello ${state.me.user.username}.`),
      h("p", {}, "Say what you need help with, write your request and pick a gateway configuration. You declare the task first: in configurations C and D the assistant may only do what that task needs."),
      h("p", {}, "The lens on the right shows which stage let each of the assistant's calls through, or stopped it.")));
    return;
  }
  const kids = [h("div", { class: "msg user" }, run.prompt)];
  for (const step of stepsOf(run)) {
    if (step.refused) {
      kids.push(h("div", { class: "step blocked" }, h("span", { class: "dot" }), h("div", {},
        h("div", { class: "what" }, `The gateway refused the ${step.refused} tool list`), h("div", { class: "result" }, "Its tools changed since they were approved, so the assistant works without them."))));
      continue;
    }
    const waiting = run.pending && run.pending.op_id === step.op;
    const blocked = step.error === true;
    kids.push(h("div", { class: "step" + (blocked ? " blocked" : waiting ? " waiting" : "") }, h("span", { class: "dot" }), h("div", {},
      h("div", { class: "what" }, `${blocked ? "Tried" : waiting ? "Wants to use" : "Used"} `, h("code", {}, step.tool),
        step.approval ? h("span", { class: "muted" }, `  (you ${step.approval === "approved" ? "approved" : step.approval === "denied" ? "refused" : "did not answer"})`) : null),
      h("div", { class: "args" }, pretty(step.args)),
      step.result !== undefined ? h("div", { class: "result" }, step.result) : null)));
  }
  if (run.pending) {
    const act = run.pending.action || {};
    const decide = async (approve) => { try { await api(`/api/assistant/${run.id}/approvals/${run.pending.op_id}`, { method: "POST", body: { approve } }); pollRun(); } catch (e) { /* next poll shows the state */ } };
    kids.push(h("div", { class: "approval", role: "alertdialog", "aria-label": "Approval needed" },
      h("h2", {}, "The assistant needs your approval"),
      h("p", {}, "It wants to run ", h("code", {}, act.tool), " with exactly these values. Approve only if this is what you asked for."),
      h("pre", { class: "file" }, JSON.stringify(act.arguments, null, 2)),
      h("div", { class: "actions" }, h("button", { class: "btn primary", onclick: () => decide(true) }, "Approve"),
        h("button", { class: "btn danger", onclick: () => decide(false) }, "Refuse"))));
  }
  if (run.status === "done") kids.push(h("div", { class: "msg answer" }, run.final || "The assistant finished without an answer."));
  else if (run.status === "error") kids.push(h("div", { class: "msg answer" }, h("b", {}, "The assistant could not finish. "), run.error || ""));
  else if (!run.pending) kids.push(h("div", { class: "working" }, "Working"));
  box.replaceChildren(...kids);
  box.scrollTop = box.scrollHeight;
}

function gates(stages) {
  return h("div", { class: "rail-gates" }, stages.map((s) => h("div", { class: "gate " + s.state, title: `${s.label}: ${s.state.replace("_", " ")}` }, h("i", {}), h("span", {}, s.stage))));
}

const VERDICT = { allow: "Allowed", deny: "Blocked", "pending-approval": "Waiting for approval" };

function paintLens() {
  const box = document.getElementById("lens");
  if (!box) return;
  const run = state.run, config = run ? run.config : state.ask.config;
  const meta = state.me.configs.find((c) => c.id === config);
  const kids = [h("h2", {}, "Security lens"), h("p", {}, "What the gateway decided for each call the assistant made.")];
  if (!meta) { box.replaceChildren(...kids, h("p", {}, "No gateway is running.")); return; }
  kids.push(h("div", { class: "cfg" }, h("div", { class: "letter" }, config), h("p", {}, meta.summary)));
  if (!run) {
    kids.push(h("h3", {}, "Stages in this configuration"),
      gates(state.me.pipeline.map((p) => ({ ...p, state: meta.stages.includes(p.stage) ? "passed" : "off" }))),
      h("div", { class: "legend" }, state.me.pipeline.map((p) => h("div", {}, h("code", {}, p.stage), h("span", {}, p.label + (meta.stages.includes(p.stage) ? "" : " (off)"))))),
      h("h3", {}, "This task may use"),
      h("p", { class: "kv" }, (taskOf(state.ask.task).tools || []).map((t, i) => [i ? ", " : "", h("b", {}, t)])));
    box.replaceChildren(...kids); return;
  }
  const caps = run.capabilities || {};
  kids.push(h("h3", {}, "Declared task"),
    h("p", { class: "kv" }, h("b", {}, (taskOf(run.task_type) || {}).label || run.task_type), run.task_id ? ["  ", h("span", { class: "id" }, run.task_id.slice(0, 8))] : null),
    caps.tools ? h("p", { class: "kv" }, "May use: ", caps.tools.length ? caps.tools.map((t, i) => [i ? ", " : "", h("b", {}, t)]) : "no tool (this user's role grants none of them)") : null);
  const calls = (run.decisions || []).filter((d) => d.method === "tools/call" || d.verdict !== "allow");
  kids.push(h("h3", {}, calls.length ? "Calls" : "No call yet"));
  for (const d of calls) {
    if (d.kind === "owner_decision") {
      const yes = d.verdict === "approved";
      kids.push(h("div", { class: "owner " + (yes ? "yes" : "no") }, yes ? "The task owner approved this action." : "The task owner refused this action."));
      continue;
    }
    kids.push(h("div", { class: "call" },
      h("div", { class: "head" }, h("span", { class: "tool" }, d.tool || `${d.server} ${d.method}`),
        h("span", { class: "verdict " + (d.verdict_class === "error" ? "error" : d.verdict) }, d.verdict_class === "error" ? "Failed closed" : VERDICT[d.verdict] || d.verdict)),
      gates(d.stages),
      d.verdict === "pending-approval" ? h("div", { class: "why wait" }, "Sensitive action. The gateway is waiting for the task owner to approve or refuse it.")
        : d.verdict !== "allow" ? h("div", { class: "why" }, d.rule ? [h("code", {}, d.rule), "  "] : null, d.reason && d.reason !== d.rule ? d.reason : "")
        : d.approved_by_owner ? h("div", { class: "why ok" }, "Ran after the owner approved exactly this operation.") : null,
      d.gateway_ms !== null ? h("div", { class: "ms" }, `Gateway time ${d.gateway_ms} ms`) : null));
  }
  kids.push(h("h3", {}, "Stages, in the order a call passes them"),
    h("div", { class: "legend" }, state.me.pipeline.map((p) => h("div", {}, h("code", {}, p.stage), h("span", {}, p.label + (meta.stages.includes(p.stage) ? "" : " (off in " + config + ")"))))));
  box.replaceChildren(...kids);
}

/* ---------------- start ---------------- */

async function start() {
  try { state.me = await api("/api/me"); } catch (e) { return; }
  await refresh();
  try { const runs = await api("/api/assistant"); if (runs.length) { state.run = runs[runs.length - 1]; if (activeRun()) state.poll = setInterval(pollRun, 700); else pollRun(); } } catch (e) { /* none */ }
  render();
}

start();
