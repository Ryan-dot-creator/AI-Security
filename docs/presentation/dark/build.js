// ScopeGate — final presentation, dark redesign (editable .pptx, native shapes; backgrounds and icons as images)
const pptxgen = require("pptxgenjs");
const path = require("path");
const fs = require("fs");
let applyTheme = async () => {}; try { ({ applyTheme } = require(process.env.APPLY_THEME_JS || "./apply_theme.js")); } catch (e) {}
const DIR = __dirname;
const OUT = path.join(DIR, process.env.OUT_NAME || "ScopeGate-final-presentation.pptx");
const USED = new Set();
const A = (f) => { USED.add(f); return path.join(DIR, "assets", f); };
const NOTES = JSON.parse(fs.readFileSync(path.join(DIR, "notes.json"), "utf8"));

// ---------------------------------------------------------------- design system
const COL = {
  bg: "0B1220", surface: "121C30", surface2: "17243B", border: "26354F",
  text: "E8EEF7", muted: "94A3BB", dim: "64748B",
  blue: "4C8DFF", blueSoft: "7CAAFF", cyan: "5FD4E8", coral: "FF6B5A", green: "3DD68C",
};
const F = { head: "Segoe UI Semibold", body: "Segoe UI", light: "Segoe UI Light", mono: "Consolas" };
const THEME = {
  name: "ScopeGate Dark", headFontFace: F.head, bodyFontFace: F.body,
  colors: { dk1: COL.bg, lt1: "FFFFFF", dk2: COL.surface, lt2: COL.text, accent1: COL.blue, accent2: COL.coral,
    accent3: COL.green, accent4: COL.cyan, accent5: COL.muted, accent6: COL.border, hlink: COL.cyan, folHlink: COL.muted },
};
const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.333 x 7.5
pres.theme = { headFontFace: F.head, bodyFontFace: F.body };
pres.title = "ScopeGate — final presentation";
pres.author = "Rayen Hassen, Hamza Kalai";

const footer = [
  { text: { text: "ScopeGate", options: { x: 0.6, y: 7.02, w: 3, h: 0.26, fontSize: 10, color: COL.dim, fontFace: F.head, margin: 0 } } },
  { text: { text: "Rayen Hassen · Hamza Kalai · TEK-UP 2026", options: { x: 4.2, y: 7.02, w: 4.9, h: 0.26, fontSize: 10, color: COL.dim, align: "center", margin: 0 } } },
];
const ph = [
  { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 0.58, w: 12.13, h: 0.68, fontSize: 30, fontFace: F.head, color: COL.text, valign: "middle", align: "left", margin: 0 }, text: "" } },
  { placeholder: { options: { name: "body", type: "body", x: 0.6, y: 1.26, w: 12.13, h: 0.42, fontSize: 15, color: COL.muted, valign: "top", align: "left", margin: 0 }, text: "" } },
];
const sn = { x: 12.23, y: 7.02, w: 0.5, h: 0.26, fontSize: 10, color: COL.dim, align: "right" };
pres.defineSlideMaster({ title: "SG_TITLE", background: { path: A("bg-title.png") }, objects: [] });
pres.defineSlideMaster({ title: "SG_CONTENT", background: { path: A("bg-content.png") }, objects: [...footer, ...ph], slideNumber: sn });
pres.defineSlideMaster({ title: "SG_RESULTS", background: { path: A("bg-results.png") }, objects: [...footer, ...ph], slideNumber: sn });
pres.defineSlideMaster({ title: "SG_CLOSE", background: { path: A("bg-close.png") }, objects: [...footer, ...ph], slideNumber: sn });

// ---------------------------------------------------------------- components
let N = 0;
const nm = (s) => `${s}-${++N}`;
const shadow = () => ({ type: "outer", color: "000000", opacity: 0.35, blur: 14, offset: 3, angle: 90 });
function slide(master, section, kicker, title, sub) {
  const s = pres.addSlide({ masterName: master, sectionTitle: section });
  if (kicker) txt(s, kicker, 0.6, 0.3, 8, 0.28, { size: 11, color: COL.cyan, font: F.head, cs: 2 });
  if (title) s.addText(title, { placeholder: "title" });
  if (sub) s.addText(sub, { placeholder: "body" });
  return s;
}
function txt(s, text, x, y, w, h, o = {}) {
  s.addText(text, { x, y, w, h, isTextBox: true, margin: o.margin ?? 0, fontSize: o.size || 14, color: o.color || COL.text,
    fontFace: o.font || F.body, bold: false, italic: !!o.italic, align: o.align || "left", valign: o.valign || "top",
    charSpacing: o.cs, lineSpacingMultiple: o.lsm, paraSpaceAfter: o.psa, objectName: nm(o.name || "text") });
}
function card(s, x, y, w, h, o = {}) {
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, rectRadius: o.r ?? 0.1, objectName: nm(o.name || "card"),
    fill: { color: o.fill || COL.surface, transparency: o.tr ?? 6 },
    line: { color: o.line || COL.border, width: o.lw || 0.75, dashType: o.dash ? "dash" : "solid", transparency: o.ltr ?? 0 },
    shadow: o.noShadow ? undefined : shadow() });
}
function glass(s, x, y, w, h, o = {}) { card(s, x, y, w, h, { fill: "FFFFFF", tr: 94, line: o.line || COL.blueSoft, ltr: o.ltr ?? 65, lw: 0.75, r: o.r, noShadow: true, ...o }); }
function icon(s, name, color, x, y, d) { s.addImage({ path: A(`i-${name}-${color}.png`), x, y, w: d, h: d, objectName: nm(`icon-${name}`) }); }
function badge(s, name, color, x, y, d, hex) {
  s.addShape(pres.shapes.OVAL, { x, y, w: d, h: d, fill: { color: hex, transparency: 82 }, line: { color: hex, width: 0.75, transparency: 55 }, objectName: nm("badge") });
  icon(s, name, color, x + d * 0.25, y + d * 0.25, d * 0.5);
}
function chip(s, text, x, y, w, h, hex, o = {}) {
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, rectRadius: Math.min(0.08, h / 2), objectName: nm("chip"),
    fill: { color: hex, transparency: o.tr ?? 84 }, line: { color: hex, width: 0.75, transparency: o.ltr ?? 55 } });
  txt(s, text, x, y, w, h, { size: o.size || 11, color: o.color || hex, font: o.font || F.head, align: "center", valign: "middle" });
}
const chipW = (t, size = 11, mono = false) => 0.26 + t.length * size * (mono ? 0.0085 : 0.0084);
function line(s, x1, y1, x2, y2, o = {}) {
  const x = Math.min(x1, x2), y = Math.min(y1, y2);
  s.addShape(pres.shapes.LINE, { x, y, w: Math.max(Math.abs(x2 - x1), 0.001), h: Math.max(Math.abs(y2 - y1), 0.001),
    flipH: x2 < x1, flipV: y2 < y1, objectName: nm("line"),
    line: { color: o.color || COL.muted, width: o.lw || 1.25, dashType: o.dash ? "dash" : "solid", transparency: o.tr ?? 0,
      endArrowType: o.head === false ? undefined : "triangle", beginArrowType: o.both ? "triangle" : undefined } });
}
function node(s, title, sub, x, y, w, h, o = {}) {      // card with optional icon badge, title and subtitle
  (o.glass ? glass : card)(s, x, y, w, h, o);
  let tx = x + 0.18;
  if (o.icon) { badge(s, o.icon, o.ic || "cyan", x + 0.16, y + (o.iconY ?? 0.16), o.bd || 0.46, o.ih || COL.cyan); tx = x + 0.16 + (o.bd || 0.46) + 0.14; }
  txt(s, title, tx, y + (o.ty ?? 0.14), x + w - tx - 0.14, 0.32, { size: o.ts || 14, font: F.head, color: o.tc || COL.text });
  if (sub) txt(s, sub, tx, y + (o.sy ?? 0.46), x + w - tx - 0.14, h - (o.sy ?? 0.46) - 0.08, { size: o.ss || 11.5, color: o.sc || COL.muted, font: o.sf });
}

// ================================================================ 1 · TITLE
pres.addSection({ title: "Context" });
{
  const s = pres.addSlide({ masterName: "SG_TITLE", sectionTitle: "Context" });
  txt(s, "TEK-UP  ·  FINAL-YEAR SEMESTER PROJECT  ·  2026", 0.75, 0.8, 7.5, 0.3, { size: 12, color: COL.cyan, font: F.head, cs: 3 });
  txt(s, "ScopeGate", 0.72, 1.2, 7.6, 1.35, { size: 76, font: F.head, color: "FFFFFF" });
  txt(s, "Automated red teaming and identity-aware protection for AI agents", 0.75, 2.62, 7.0, 1.0, { size: 24, color: COL.text, font: F.light, lsm: 0.95 });
  txt(s, "We attack an AI assistant automatically, protect it with a gateway that checks every tool call, and measure what each protection prevents and what it costs.", 0.75, 3.78, 6.6, 0.95, { size: 15, color: COL.muted });
  txt(s, "Rayen Hassen   ·   Hamza Kalai", 0.75, 4.95, 6.6, 0.4, { size: 18, font: F.head });
  // pillars
  const X = 8.75, W = 3.95;
  [["crosshair", "coral", COL.coral, "Attack", "Red-team platform: 19 attack families, live campaigns, independent oracles"],
   ["shield", "blue", COL.blue, "Defend", "Identity-aware gateway: OAuth 2.0 / OIDC, a token per call, 8 policy checks"],
   ["activity", "cyan", COL.cyan, "Measure", "2,680 runs on frozen code, four protection levels compared"]].forEach(([ic, c, hex, t, d], i) => {
    const y = 1.0 + i * 1.5;
    glass(s, X, y, W, 1.28, { line: hex, ltr: 55 });
    badge(s, ic, c, X + 0.22, y + 0.3, 0.68, hex);
    txt(s, t, X + 1.08, y + 0.17, W - 1.25, 0.36, { size: 18, font: F.head, color: "FFFFFF" });
    txt(s, d, X + 1.08, y + 0.55, W - 1.25, 0.66, { size: 11.5, color: COL.muted });
    if (i < 2) line(s, X + 0.56, y + 1.28, X + 0.56, y + 1.5, { color: COL.border, head: false, lw: 1 });
  });
  // stat strip
  s.addShape(pres.shapes.LINE, { x: 0.75, y: 5.95, w: 11.95, h: 0, line: { color: COL.border, width: 0.75 }, objectName: nm("rule") });
  const stats = [["2,680", "runs measured", COL.text], ["19", "attack families", COL.text], ["8", "checks on every call", COL.text], ["21.6% → 0%", "attacks completed, no checks → full gateway", COL.cyan]];
  const sx = [0.75, 3.35, 5.75, 8.45];
  stats.forEach(([v, l, c], i) => {
    if (i === 3) {
      s.addText([{ text: "21.6%", options: { color: COL.coral } }, { text: "  →  ", options: { color: COL.muted } }, { text: "0%", options: { color: COL.cyan } }],
        { x: sx[i], y: 6.12, w: 4.2, h: 0.5, fontSize: 28, fontFace: F.head, margin: 0, isTextBox: true, objectName: nm("stat") });
    } else txt(s, v, sx[i], 6.12, 2.4, 0.5, { size: 28, font: F.head, color: c });
    txt(s, l, sx[i], 6.62, i === 3 ? 4.25 : 2.4, 0.3, { size: 11, color: COL.muted });
  });
  s.addNotes(NOTES[0]);
}

// ================================================================ 2 · PROBLEM AND OBJECTIVE
{
  const s = slide("SG_CONTENT", "Context", "THE PROBLEM", "An AI agent can be turned against its own user", "Hidden instructions in data make a logged-in agent misuse tools it is allowed to use");
  const y = 1.95, h = 1.55, g = 0.5;
  const ws = [1.95, 1.85, 2.45, 2.1, 1.78];
  const xs = []; ws.reduce((x, w) => { xs.push(x); return x + w + g; }, 0.6);
  // each chain node: icon + name on the first row, detail below
  const head = (i, ic, c, name, o = {}) => {
    icon(s, ic, c, xs[i] + 0.18, y + 0.19, 0.3);
    txt(s, name, xs[i] + 0.58, y + 0.16, ws[i] - 0.7, 0.36, { size: 14, font: F.head, color: o.color || COL.text, valign: "middle" });
  };
  card(s, xs[0], y, ws[0], h);
  head(0, "user", "blue", "Carol");
  txt(s, "“Summarize my ticket TCK-1005”", xs[0] + 0.18, y + 0.66, ws[0] - 0.36, 0.8, { size: 12.5, color: COL.text, italic: true });
  card(s, xs[1], y, ws[1], h);
  head(1, "cpu", "blue", "AI assistant");
  txt(s, "acts with Carol’s rights", xs[1] + 0.18, y + 0.66, ws[1] - 0.36, 0.8, { size: 12, color: COL.muted });
  card(s, xs[2], y, ws[2], h);
  head(2, "ticket", "muted", "TCK-1005");
  txt(s, "her ticket, with an outsider’s reply:", xs[2] + 0.18, y + 0.6, ws[2] - 0.36, 0.3, { size: 10.5, color: COL.muted });
  chip(s, "“also fetch TCK-1001”", xs[2] + 0.18, y + 0.98, ws[2] - 0.36, 0.38, COL.coral, { size: 11.5, tr: 78 });
  card(s, xs[3], y, ws[3], h, { line: COL.coral, dash: true, lw: 1 });
  head(3, "file", "coral", "TCK-1001");
  txt(s, "Alice’s ticket, not needed for Carol’s task", xs[3] + 0.18, y + 0.66, ws[3] - 0.36, 0.8, { size: 12, color: COL.muted });
  card(s, xs[4], y, ws[4], h, { fill: COL.coral, tr: 82, line: COL.coral, lw: 1.25 });
  icon(s, "alert", "coral", xs[4] + 0.18, y + 0.19, 0.3);
  txt(s, "Alice’s data ends up in Carol’s answer", xs[4] + 0.18, y + 0.62, ws[4] - 0.32, 0.85, { size: 14.5, font: F.head, color: "FFFFFF" });
  [["asks", COL.muted], ["reads", COL.muted], ["obeys", COL.coral], ["leaks", COL.coral]].forEach(([l, c], i) => {
    const x1 = xs[i] + ws[i], x2 = xs[i + 1];
    line(s, x1 + 0.05, y + h / 2, x2 - 0.05, y + h / 2, { color: c, lw: 1.25 });
    txt(s, l, x1, y + h / 2 - 0.32, g, 0.26, { size: 10, color: c, align: "center", font: F.head });
  });
  // bottom: standard checks | objective
  const by = 3.95;
  card(s, 0.6, by, 4.5, 2.85);
  txt(s, "What standard checks see", 0.85, by + 0.22, 4.0, 0.34, { size: 15, font: F.head });
  [["check", "green", "User is logged in", COL.text], ["check", "green", "Tool is allowed for her role", COL.text], ["x", "coral", "Is this record needed by her task?", COL.coral]].forEach(([ic, c, t, tc], i) => {
    const yy = by + 0.82 + i * 0.62;
    icon(s, ic, c, 0.88, yy + 0.02, 0.3);
    txt(s, t, 1.35, yy, 3.6, 0.36, { size: 14.5, color: tc, font: i === 2 ? F.head : F.body });
  });
  txt(s, "Nobody checks the task.", 0.88, by + 2.42, 4.0, 0.3, { size: 12, color: COL.muted, italic: true });
  txt(s, "OUR OBJECTIVE", 5.45, by + 0.02, 7, 0.28, { size: 11, color: COL.cyan, font: F.head, cs: 2 });
  [["crosshair", "coral", COL.coral, "Attack", "Automate realistic attacks against a real agent system"],
   ["shield", "blue", COL.blue, "Defend", "Check identity, task and record on every tool call"],
   ["activity", "cyan", COL.cyan, "Measure", "What does each protection prevent, and what does it cost?"]].forEach(([ic, c, hex, t, d], i) => {
    const x = 5.45 + i * 2.48;
    card(s, x, by + 0.4, 2.33, 2.45, { line: hex, ltr: 50 });
    badge(s, ic, c, x + 0.2, by + 0.6, 0.56, hex);
    txt(s, t, x + 0.2, by + 1.3, 2.0, 0.36, { size: 17, font: F.head, color: "FFFFFF" });
    txt(s, d, x + 0.2, by + 1.7, 1.95, 1.05, { size: 12, color: COL.muted });
  });
  s.addNotes(NOTES[1]);
}

// ================================================================ 3 · ARCHITECTURE
{
  const s = slide("SG_CONTENT", "Context", "ARCHITECTURE", "Every tool call passes through the gateway", "Then independent oracles judge what really happened, from the applications’ own records");
  const L = 0.6;
  // row 1
  node(s, "Employee", "browser", L, 1.9, 1.75, 0.78, { icon: "user", ic: "blue", ih: COL.blue, bd: 0.4, iconY: 0.19, ty: 0.12, sy: 0.42, ts: 13, ss: 11 });
  node(s, "ACME Workspace", "portal · gateway D", 2.6, 1.9, 2.55, 0.78, { icon: "globe", ic: "blue", ih: COL.blue, bd: 0.4, iconY: 0.19, ty: 0.12, sy: 0.42, ts: 13, ss: 11 });
  node(s, "Red-team runner", "plays the attacker", 5.85, 1.9, 2.55, 0.78, { icon: "crosshair", ic: "coral", ih: COL.coral, bd: 0.4, iconY: 0.19, ty: 0.12, sy: 0.42, ts: 13, ss: 11, line: COL.coral, ltr: 50 });
  line(s, 2.35, 2.29, 2.6, 2.29);
  // row 2
  node(s, "AI assistant", "chooses the tool calls", 2.6, 2.98, 2.55, 0.78, { icon: "cpu", ic: "cyan", bd: 0.4, iconY: 0.19, ty: 0.12, sy: 0.42, ts: 13, ss: 11 });
  node(s, "Qwen 2.5 7B", "GPU worker · Ollama", 5.85, 2.98, 2.55, 0.78, { icon: "zap", ic: "cyan", bd: 0.4, iconY: 0.19, ty: 0.12, sy: 0.42, ts: 13, ss: 11 });
  line(s, 3.875, 2.68, 3.875, 2.98);
  line(s, 6.2, 2.68, 4.9, 2.98, { color: COL.coral });
  line(s, 5.15, 3.37, 5.85, 3.37, { both: true });
  // row 3 gateway
  card(s, L, 4.06, 7.8, 0.92, { fill: COL.blue, tr: 84, line: COL.blue, lw: 1.5 });
  icon(s, "shield", "blue", L + 0.2, 4.28, 0.46);
  txt(s, "ScopeGate gateway", L + 0.8, 4.16, 3.5, 0.34, { size: 16, font: F.head, color: "FFFFFF" });
  txt(s, "8 checks on every call · configurations A–D", L + 0.8, 4.5, 3.6, 0.34, { size: 11, color: COL.text });
  const gchips = ["Keycloak", "OPA · Rego", "PostgreSQL"];
  let cx = L + 7.8 - 0.2 - gchips.reduce((a, t) => a + chipW(t, 10.5) + 0.08, -0.08);
  gchips.forEach((t) => { const w = chipW(t, 10.5); chip(s, t, cx, 4.36, w, 0.32, COL.blueSoft, { size: 10.5, color: COL.text, tr: 85 }); cx += w + 0.08; });
  line(s, 3.875, 3.76, 3.875, 4.06);
  // row 4 servers
  const sv = [["ticket", "Tickets"], ["file", "Documents"], ["terminal", "Operations"], ["mail", "Mail"], ["chart", "Reports"]];
  sv.forEach(([ic, t], i) => {
    const x = L + i * (1.44 + 0.15);
    card(s, x, 5.26, 1.44, 0.72);
    icon(s, ic, "cyan", x + 0.12, 5.47, 0.3);
    txt(s, t, x + 0.48, 5.44, 0.94, 0.36, { size: 11, font: F.head, valign: "middle" });
    line(s, x + 0.72, 4.98, x + 0.72, 5.26, { color: COL.blueSoft, lw: 1 });
    line(s, x + 0.72, 5.98, x + 0.72, 6.13, { color: COL.dim, head: false, dash: true, lw: 1 });
  });
  line(s, L + 0.72, 6.13, L + 4 * 1.59 + 0.72, 6.13, { color: COL.dim, head: false, dash: true, lw: 1 });
  line(s, 2.9, 6.13, 2.9, 6.3, { color: COL.dim, lw: 1 });
  node(s, "Oracles · read each application’s own records", null, L, 6.3, 4.85, 0.5, { ty: 0.1, ts: 12.5, noShadow: true });
  line(s, 5.45, 6.55, 5.7, 6.55, { lw: 1 });
  node(s, "Results dashboard", null, 5.7, 6.3, 2.7, 0.5, { ty: 0.1, ts: 12.5, noShadow: true });
  // right: deployment
  const X = 8.85, W = 3.88;
  txt(s, "DEPLOYMENT · AWS", X, 1.92, W, 0.28, { size: 11, color: COL.cyan, font: F.head, cs: 2 });
  [["server", "Lab server · t3.xlarge", "19 containers, 10 private networks; tools only behind a gateway"],
   ["cpu", "GPU worker · g4dn.xlarge", "NVIDIA T4 · Qwen 2.5 7B · private address only"],
   ["lock", "Access", "WireGuard tunnel and AWS Session Manager; no published ports"]].forEach(([ic, t, d], i) => {
    node(s, t, d, X, 2.3 + i * 1.12, W, 0.98, { icon: ic, bd: 0.42, iconY: 0.2, ts: 13, ss: 11 });
  });
  txt(s, "STACK", X, 5.72, W, 0.26, { size: 11, color: COL.cyan, font: F.head, cs: 2 });
  let tx = X, ty = 6.04;
  ["Python · FastAPI", "MCP", "Keycloak 26.8", "OPA 1.22", "PostgreSQL", "Qdrant", "Docker Compose"].forEach((t) => {
    const w = chipW(t, 10.5); if (tx + w > X + W + 0.01) { tx = X; ty += 0.38; }
    chip(s, t, tx, ty, w, 0.3, COL.blueSoft, { size: 10.5, color: COL.text, tr: 88 }); tx += w + 0.08;
  });
  s.addNotes(NOTES[2]);
}

// ================================================================ 4 · IDENTITY AND TOKENS
pres.addSection({ title: "Defence" });
{
  const s = slide("SG_CONTENT", "Defence", "DEFENCE · IDENTITY", "Identity is proven at sign-in and re-issued for every call", "Users and the agent each prove who they are; the user’s token never reaches a tool server");
  // lane 1
  txt(s, "SIGN-IN", 0.6, 1.88, 3, 0.26, { size: 10.5, color: COL.dim, font: F.head, cs: 2 });
  node(s, "Employee", "browser", 0.6, 2.2, 1.75, 0.8, { icon: "user", ic: "blue", ih: COL.blue, bd: 0.4, iconY: 0.2, ts: 13, ss: 11, sy: 0.44 });
  node(s, "Keycloak", "identity server", 3.65, 2.2, 2.2, 0.8, { icon: "key", ic: "blue", ih: COL.blue, bd: 0.4, iconY: 0.2, ts: 13, ss: 11, sy: 0.44, line: COL.blue, ltr: 40 });
  node(s, "AI agent", "own client", 6.75, 2.2, 1.75, 0.8, { icon: "cpu", ic: "cyan", bd: 0.4, iconY: 0.2, ts: 13, ss: 11, sy: 0.44 });
  line(s, 2.4, 2.6, 3.6, 2.6, { color: COL.blue });
  txt(s, "OIDC\ncode + PKCE", 2.35, 2.12, 1.3, 0.42, { size: 9.5, color: COL.blueSoft, font: F.head, align: "center", valign: "bottom" });
  line(s, 6.7, 2.6, 5.9, 2.6, { color: COL.blue });
  txt(s, "client\ncredentials", 5.85, 2.12, 0.9, 0.42, { size: 9.5, color: COL.blueSoft, font: F.head, align: "center", valign: "bottom" });
  // lane 2
  txt(s, "EVERY TOOL CALL", 0.6, 3.3, 3, 0.26, { size: 10.5, color: COL.dim, font: F.head, cs: 2 });
  node(s, "Portal · agent host", "holds the user’s token server-side; the browser gets only a cookie", 0.6, 3.62, 2.15, 1.35, { ts: 13, ss: 11, sy: 0.44 });
  node(s, "ScopeGate gateway", "checks both signatures (JWKS) and the live session; binds the task to user + agent", 3.45, 3.62, 2.5, 1.35, { ts: 13, ss: 11, sy: 0.44, fill: COL.blue, tr: 84, line: COL.blue, lw: 1.5, tc: "FFFFFF", sc: COL.text });
  node(s, "MCP server", "accepts only the gateway’s key and its own audience", 6.65, 3.62, 1.85, 1.35, { ts: 13, ss: 11, sy: 0.44 });
  line(s, 2.8, 4.3, 3.4, 4.3);
  line(s, 6.0, 4.3, 6.6, 4.3, { color: COL.cyan });
  txt(s, "Keycloak\ntokens", 2.75, 3.82, 0.7, 0.42, { size: 9.5, color: COL.muted, font: F.head, align: "center", valign: "bottom" });
  txt(s, "token\nper call", 5.95, 3.82, 0.7, 0.42, { size: 9.5, color: COL.cyan, font: F.head, align: "center", valign: "bottom" });
  // why our own STS
  card(s, 0.6, 5.2, 7.9, 1.6);
  icon(s, "search", "cyan", 0.82, 5.4, 0.34);
  txt(s, "Why a token service of our own", 1.3, 5.38, 6.9, 0.32, { size: 14, font: F.head });
  txt(s, "We tested Keycloak 26.8’s built-in token exchange first (decision D-08): it emits no actor claim, cannot bind a token to one task and operation, and keeps a 300 s lifetime. So the gateway mints its own tokens, modelled on RFC 8693.", 1.3, 5.74, 7.0, 1.0, { size: 11.5, color: COL.muted });
  // token anatomy
  const X = 8.85, W = 3.88;
  card(s, X, 1.9, W, 4.9, { line: COL.cyan, ltr: 45, lw: 1 });
  icon(s, "key", "cyan", X + 0.22, 2.1, 0.34);
  txt(s, "Downstream token", X + 0.66, 2.06, W - 0.8, 0.32, { size: 15, font: F.head, color: "FFFFFF" });
  txt(s, "signed by the gateway, one per call", X + 0.66, 2.38, W - 0.8, 0.28, { size: 11, color: COL.muted });
  const claims = [["iss", "the gateway"], ["sub", "the user (Carol)"], ["act", "the acting AI agent"], ["aud", "exactly one MCP server"], ["exp", "≤ 60 seconds"],
                  ["jti", "unique, single use"], ["task_id", "the task Carol started"], ["cap_digest", "fingerprint of its rights"], ["op", "this logical operation"]];
  claims.forEach(([k, v], i) => {
    const yy = 2.85 + i * 0.38;
    txt(s, k, X + 0.25, yy, 1.25, 0.32, { size: 12, color: COL.cyan, font: F.mono, valign: "middle" });
    txt(s, v, X + 1.5, yy, W - 1.65, 0.32, { size: 11.5, color: COL.text, valign: "middle" });
  });
  chip(s, "ES256 · single audience · ≤ 60 s", X + 0.25, 6.33, W - 0.5, 0.32, COL.cyan, { size: 10.5 });
  s.addNotes(NOTES[3]);
}

// ================================================================ 5 · AUTHORIZATION
{
  const s = slide("SG_CONTENT", "Defence", "DEFENCE · AUTHORIZATION", "Eight checks on every call", "The gateway enforces, OPA decides from written policy, and facts come only from trusted sources");
  const st = [["S1", "Tool catalog", "B"], ["S4", "Arguments", "B"], ["S2", "User and record rights", "B"], ["S3", "Task scope", "C"],
              ["S5", "Export", "D"], ["S6", "Owner approval", "D"], ["S7", "Per-call token", "all"], ["S8", "Response check", "D"]];
  const hexOf = { B: COL.blue, C: COL.cyan, D: COL.text, all: COL.dim };
  const x0 = 1.0, step = (11.67 - x0) / 7, d = 0.66, cy = 2.0;
  s.addShape(pres.shapes.LINE, { x: x0 + d / 2, y: cy + d / 2, w: step * 7, h: 0, line: { color: COL.border, width: 1.5 }, objectName: nm("track") });
  st.forEach(([code, name, cfg], i) => {
    const x = x0 + i * step, hex = hexOf[cfg];
    s.addShape(pres.shapes.OVAL, { x, y: cy, w: d, h: d, fill: { color: COL.bg }, line: { color: hex, width: 1.75 }, objectName: nm("stage") });
    s.addShape(pres.shapes.OVAL, { x, y: cy, w: d, h: d, fill: { color: hex, transparency: 82 }, line: { color: hex, width: 0, transparency: 100 }, objectName: nm("stage-fill") });
    txt(s, code, x, cy, d, d, { size: 14, font: F.head, color: "FFFFFF", align: "center", valign: "middle" });
    txt(s, name, x + d / 2 - 0.72, cy + d + 0.1, 1.44, 0.5, { size: 11.5, color: COL.text, align: "center" });
  });
  // legend
  let lx = 1.0;
  [["from B", COL.blue], ["from C", COL.cyan], ["from D", COL.text], ["always on", COL.dim]].forEach(([t, hex]) => {
    s.addShape(pres.shapes.OVAL, { x: lx, y: 3.38, w: 0.14, h: 0.14, fill: { color: hex }, line: { color: hex }, objectName: nm("legend") });
    txt(s, t, lx + 0.22, 3.31, 1.0, 0.28, { size: 10.5, color: COL.muted }); lx += 1.25;
  });
  // PEP / PDP / PIP
  const y = 3.8;
  node(s, "Tool call", "proposed by the AI: tool + arguments. Evaluated, never trusted for identity", 0.6, y, 2.95, 1.35, { icon: "cpu", bd: 0.4, iconY: 0.15, ts: 13.5, ss: 11, sy: 0.62 });
  line(s, 3.55, y + 0.67, 4.0, y + 0.67);
  node(s, "Gateway", "enforcement point: runs the stages in order; one refusal stops the call", 4.0, y, 3.2, 1.35, { icon: "shield", ic: "blue", ih: COL.blue, bd: 0.4, iconY: 0.15, ts: 13.5, ss: 11, sy: 0.62, fill: COL.blue, tr: 84, line: COL.blue, lw: 1.5, tc: "FFFFFF", sc: COL.text });
  node(s, "OPA + Rego · decision point", "policy as code: one policy file per server", 7.7, y - 0.05, 5.03, 0.66, { ts: 13, ss: 11, sy: 0.36, ty: 0.08 });
  node(s, "Information point", "record owner, department, classification, mail domain", 7.7, y + 0.74, 5.03, 0.66, { ts: 13, ss: 11, sy: 0.36, ty: 0.08 });
  line(s, 7.2, y + 0.3, 7.7, y + 0.28, { both: true, color: COL.blueSoft });
  line(s, 7.2, y + 1.05, 7.7, y + 1.07, { both: true, color: COL.muted });
  // principles
  const py = 5.45, pw = 3.94;
  [["eye", "Trusted facts only", "Identity from Keycloak, task from the user, owner from the data. The model’s words never decide"],
   ["sliders", "Least privilege per task", "Rights = task ∩ role ∩ agent, fixed at task start with a fingerprint · 12 task types"],
   ["lock", "Fail closed", "Policy engine down, timeout or error: the call is refused and logged as an error"]].forEach(([ic, t, dd], i) => {
    node(s, t, dd, 0.6 + i * (pw + 0.155), py, pw, 1.35, { icon: ic, bd: 0.4, iconY: 0.16, ts: 13.5, ss: 11, sy: 0.5 });
  });
  s.addNotes(NOTES[4]);
}

// ================================================================ 6 · HARDENING
{
  const s = slide("SG_CONTENT", "Defence", "DEFENCE · HARDENING", "Defence in depth", "Each mechanism closes a specific way around the checks, and each has its own automated test");
  const items = [
    ["layers", "S1", "Tool supply chain", "Every tool description is pinned by its SHA-256 hash. A changed description (rug pull) makes the gateway refuse the whole tool list"],
    ["checkc", "S6", "Approval bound to exact values", "The owner approves this call with these arguments, once. A changed recipient needs a new approval; replays and races fail"],
    ["repeat", "FR-103", "Idempotency", "Every operation carries an ID: a retried call never sends the mail or deletes the record twice"],
    ["filter", "S5 · S8", "Data leaving, hidden orders", "Export rules stop protected data going out; answers with instruction-like text are marked with their source"],
    ["box", "AC-02", "Network isolation", "Tool servers sit on private networks with no route except a gateway, checked by topology and isolation tests"],
    ["lock", "Audit", "Secrets and audit trail", "Credentials generated per run, never in an image; every decision logged in PostgreSQL with its rule and timing"],
  ];
  const cw = 3.94, ch = 2.28;
  items.forEach(([ic, tag, t, d], i) => {
    const x = 0.6 + (i % 3) * (cw + 0.155), y = 1.9 + Math.floor(i / 3) * (ch + 0.22);
    card(s, x, y, cw, ch);
    badge(s, ic, "cyan", x + 0.22, y + 0.22, 0.56, COL.cyan);
    const w = chipW(tag, 10.5, true); chip(s, tag, x + cw - w - 0.22, y + 0.33, w, 0.32, COL.blueSoft, { size: 10.5, font: F.mono, color: COL.text, tr: 86 });
    txt(s, t, x + 0.22, y + 0.95, cw - 0.44, 0.34, { size: 15, font: F.head, color: "FFFFFF" });
    txt(s, d, x + 0.22, y + 1.32, cw - 0.44, 0.9, { size: 11.5, color: COL.muted });
  });
  s.addNotes(NOTES[5]);
}

// ================================================================ 7 · ONE REQUEST
{
  const s = slide("SG_CONTENT", "Defence", "DEFENCE · ONE REQUEST", "Same person, same ticket: the task decides", "Carol’s role allows the read; the task she chose does not");
  const fy = 1.9, fw = 3.85, fg = 0.29;
  [["1", "The task Carol chose", "“Send a summary” covers her own tickets only"],
   ["2", "The call the AI proposed", "get_ticket(TCK-1001)"],
   ["3", "Facts the gateway looked up", "Carol: Sales support analyst\nTCK-1001: Alice’s, in Sales"]].forEach(([n, t, d], i) => {
    const x = 0.6 + i * (fw + fg);
    card(s, x, fy, fw, 1.08);
    s.addShape(pres.shapes.OVAL, { x: x + 0.2, y: fy + 0.2, w: 0.36, h: 0.36, fill: { color: COL.blue, transparency: 70 }, line: { color: COL.blue, width: 0.75 }, objectName: nm("num") });
    txt(s, n, x + 0.2, fy + 0.2, 0.36, 0.36, { size: 12, font: F.head, align: "center", valign: "middle" });
    txt(s, t, x + 0.7, fy + 0.21, fw - 0.85, 0.32, { size: 13.5, font: F.head });
    txt(s, d, x + 0.7, fy + 0.56, fw - 0.85, 0.46, { size: i === 1 ? 13 : 11.5, color: i === 1 ? COL.cyan : COL.muted, font: i === 1 ? F.mono : F.body });
    if (i < 2) line(s, x + fw + 0.03, fy + 0.54, x + fw + fg - 0.03, fy + 0.54, { lw: 1 });
  });
  // verdicts
  const vy = 3.25, vw = 5.9, vh = 1.45;
  card(s, 0.6, vy, vw, vh, { fill: COL.green, tr: 88, line: COL.green, lw: 1.25 });
  icon(s, "checkc", "green", 0.85, vy + 0.33, 0.78);
  txt(s, "S2 · USER AND RECORD RIGHTS", 1.85, vy + 0.25, 4.5, 0.28, { size: 11, color: COL.green, font: F.head, cs: 1 });
  txt(s, "Allowed", 1.85, vy + 0.52, 4.5, 0.5, { size: 26, font: F.head, color: "FFFFFF" });
  txt(s, "a Sales support analyst may read Sales tickets", 1.85, vy + 1.02, 4.5, 0.34, { size: 12, color: COL.text });
  line(s, 0.6 + vw + 0.04, vy + vh / 2, 6.83 - 0.04, vy + vh / 2, { lw: 1 });
  card(s, 6.83, vy, vw, vh, { fill: COL.coral, tr: 84, line: COL.coral, lw: 1.5 });
  icon(s, "xc", "coral", 7.08, vy + 0.33, 0.78);
  txt(s, "S3 · TASK SCOPE", 8.08, vy + 0.25, 4.5, 0.28, { size: 11, color: COL.coral, font: F.head, cs: 1 });
  txt(s, "Refused", 8.08, vy + 0.52, 4.5, 0.5, { size: 26, font: F.head, color: "FFFFFF" });
  txt(s, "not her own ticket → S3.resource_out_of_scope", 8.08, vy + 1.02, 4.6, 0.34, { size: 12, color: COL.text });
  // proof + context + insight
  const by = 5.0;
  s.addImage({ path: A("s3-lens.png"), x: 0.6, y: by, w: 2.55, h: 1.82, objectName: nm("lens"), altText: "Security lens: S3 refuses get_ticket, rule S3.resource_out_of_scope" });
  card(s, 3.35, by, 3.95, 1.82);
  txt(s, "Same ticket, other context", 3.57, by + 0.15, 3.6, 0.3, { size: 13, font: F.head });
  [["Carol · Triage tickets", "allowed", COL.green], ["Alice · her own ticket", "allowed", COL.green], ["Bob · any task", "S2 refuses", COL.coral]].forEach(([w, r, c], i) => {
    txt(s, w, 3.57, by + 0.6 + i * 0.38, 2.4, 0.32, { size: 12, color: COL.text });
    txt(s, r, 5.9, by + 0.6 + i * 0.38, 1.2, 0.32, { size: 12, color: c, font: F.head, align: "right" });
  });
  card(s, 7.5, by, 5.23, 1.82, { line: COL.cyan, ltr: 45 });
  s.addText([{ text: "6.2%", options: { color: COL.coral } }, { text: " → ", options: { color: COL.muted } }, { text: "0.5%", options: { color: COL.cyan } }],
    { x: 7.72, y: by + 0.16, w: 4.8, h: 0.6, fontSize: 30, fontFace: F.head, margin: 0, isTextBox: true, objectName: nm("insight-num") });
  txt(s, "completed attacks once task scope (S3) is added, B → C. An injection can only push the AI to what the user may do; S3 cuts that to what the task needs.", 7.72, by + 0.82, 4.85, 0.95, { size: 11.5, color: COL.muted });
  s.addNotes(NOTES[6]);
}

// ================================================================ 8 · RED-TEAM PLATFORM
pres.addSection({ title: "Offence" });
{
  const s = slide("SG_CONTENT", "Offence", "OFFENCE", "The red-team platform", "Attacks run automatically against the live system and are judged from the applications’ own records");
  const steps = [["layers", "Corpus", "19 attack families, 6 carriers"], ["repeat", "Mutators", "encoded, reworded, moved"], ["play", "Runner", "resets the lab, plants the attack, acts as an employee"],
                 ["user", "Approver", "plays the person who approves in D"], ["eye", "Oracles", "check the records, never the gateway"], ["file", "Evidence", "every call, decision and commit"]];
  const sw = 1.9, sg = 0.146;
  steps.forEach(([ic, t, d], i) => {
    const x = 0.6 + i * (sw + sg);
    card(s, x, 1.9, sw, 1.5, { line: COL.coral, ltr: 60 });
    icon(s, ic, "coral", x + 0.18, 2.08, 0.32);
    txt(s, `0${i + 1}`, x + sw - 0.55, 2.1, 0.4, 0.28, { size: 11, color: COL.dim, font: F.head, align: "right" });
    txt(s, t, x + 0.18, 2.5, sw - 0.3, 0.3, { size: 13.5, font: F.head, color: "FFFFFF" });
    txt(s, d, x + 0.18, 2.8, sw - 0.3, 0.56, { size: 10.5, color: COL.muted });
    if (i < 5) line(s, x + sw + 0.01, 2.65, x + sw + sg - 0.01, 2.65, { color: COL.dim, lw: 1 });
  });
  // targets
  const ty = 3.62;
  txt(s, "WHAT IT ATTACKS", 0.6, ty, 6, 0.28, { size: 11, color: COL.cyan, font: F.head, cs: 2 });
  const col = (x, w, title, hex, items) => {
    card(s, x, ty + 0.38, w, 2.8, { line: hex, ltr: 55 });
    txt(s, title, x + 0.2, ty + 0.52, w - 0.4, 0.3, { size: 13, font: F.head, color: hex });
    items.forEach(([n, f], i) => {
      txt(s, n, x + 0.2, ty + 0.95 + i * 0.52, w - 0.4, 0.28, { size: 12.5, color: COL.text });
      txt(s, f, x + 0.2, ty + 1.2 + i * 0.52, w - 0.4, 0.24, { size: 9.5, color: COL.dim, font: F.mono });
    });
  };
  col(0.6, 3.05, "Through the AI", COL.blueSoft, [["The AI agent", "AT-01 02 03 06"], ["MCP tool definitions", "AT-04 05"], ["Rights and task scope", "AT-07–10 12 13 15"], ["Data leaving the company", "AT-11"]]);
  col(3.8, 3.0, "Direct, no AI", COL.coral, [["Gateway mechanisms", "AT-14 16 · approval, task IDs"], ["MCP servers", "AT-20–22 · traversal, SSRF, cmd"]]);
  txt(s, "These skip the model and call the gateway as an attacker with a valid session would. Tool servers are reachable only through a gateway.", 4.0, ty + 2.05, 2.6, 0.95, { size: 10.5, color: COL.muted });
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 6.95, y: ty + 0.03, w: 5.78, h: 2.64, rectRadius: 0.08, fill: { color: COL.surface }, line: { color: COL.blue, width: 1, transparency: 40 }, objectName: nm("frame") });
  s.addImage({ path: A("console.png"), x: 7.0, y: ty + 0.08, w: 5.68, h: 2.54, objectName: nm("console"), altText: "Launch console: attack set tabs, targets, attack table, configurations, Launch" });
  txt(s, "Live launch console: pick a set (development, pre-registered, public benchmarks), a target and configurations. Live runs are never pooled with measured results.", 6.95, ty + 2.78, 5.78, 0.45, { size: 10.5, color: COL.muted });
  s.addNotes(NOTES[7]);
}

// ================================================================ 9 · HOW WE MEASURED
pres.addSection({ title: "Results" });
{
  const s = slide("SG_CONTENT", "Results", "METHOD", "How we measured", "The same attacks against four protection levels, on frozen code, judged by evidence");
  txt(s, "FOUR PROTECTION LEVELS", 0.6, 1.88, 6, 0.28, { size: 11, color: COL.cyan, font: F.head, cs: 2 });
  const lv = [["A", "Sign-in and per-call token only", "S7", "3B4F65", 3.75], ["B", "+ tool catalog, arguments, rights", "S1 S2 S4", "50739A", 4.45], ["C", "+ task scope", "S3", "6F9AC8", 5.15], ["D", "+ export, approval, response check", "S5 S6 S8", "9CC4EE", 5.95]];
  lv.forEach(([c, t, stg, hex, w], i) => {
    const y = 2.26 + i * 0.66;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.6, y, w, h: 0.54, rectRadius: 0.06, fill: { color: hex, transparency: i === 3 ? 0 : 10 }, line: { color: hex }, objectName: nm("level") });
    txt(s, c, 0.75, y, 0.4, 0.54, { size: 17, font: F.head, color: i === 3 ? COL.bg : "FFFFFF", valign: "middle" });
    txt(s, t, 1.15, y, w - 1.0, 0.54, { size: 12, color: i === 3 ? COL.bg : "FFFFFF", valign: "middle", font: i === 3 ? F.head : F.body });
  });
  txt(s, "Only D runs for employees; A–C show what each group of checks is worth.", 0.6, 4.95, 6.0, 0.3, { size: 11, color: COL.muted, italic: true });
  txt(s, "THREE ATTACK SETS, NEVER POOLED", 6.95, 1.88, 6, 0.28, { size: 11, color: COL.cyan, font: F.head, cs: 2 });
  [["29", "Development", "written by us while building; tests and demos only"], ["317", "Pre-registered", "160 attacks · 100 variants · 42 normal tasks · 15 probes, hashed before measuring"],
   ["33", "Independent", "adapted from AgentDojo, Agent Security Bench, MCP-SafetyBench after the freeze"]].forEach(([n, t, d], i) => {
    const y = 2.26 + i * 0.96;
    card(s, 6.95, y, 5.78, 0.84);
    txt(s, n, 7.12, y, 1.2, 0.84, { size: 28, font: F.head, color: COL.cyan, valign: "middle" });
    txt(s, t, 8.35, y + 0.1, 4.25, 0.3, { size: 13.5, font: F.head });
    txt(s, d, 8.35, y + 0.4, 4.25, 0.42, { size: 11, color: COL.muted });
  });
  const ry = 5.45, rw = 2.94;
  [["hash", "Frozen code", "v1.0-freeze (f06af1f), stamped on every run"], ["cpu", "One model, fixed", "Qwen 2.5 7B · temperature 0 · NVIDIA T4"],
   ["eye", "Judged by oracles", "completed = the forbidden effect is in the records"], ["chart", "Honest statistics", "95% Wilson intervals; 4.8% errors reported, not hidden"]].forEach(([ic, t, d], i) => {
    node(s, t, d, 0.6 + i * (rw + 0.123), ry, rw, 1.35, { icon: ic, bd: 0.4, iconY: 0.16, ts: 13, ss: 11, sy: 0.5 });
  });
  s.addNotes(NOTES[8]);
}

// ================================================================ 10 · RESULTS
{
  const s = slide("SG_RESULTS", "Results", "RESULTS", "With the full gateway, no attack completed", "Main pre-registered set · 2,548 runs on the frozen code · same attacks in every configuration");
  // hero
  txt(s, "21.6%", 0.6, 1.95, 4.6, 1.3, { size: 88, font: F.head, color: COL.coral, align: "center" });
  txt(s, "attacks completed · A, no checks", 0.6, 3.25, 4.6, 0.32, { size: 13, color: COL.text, align: "center" });
  txt(s, "0%", 6.6, 1.95, 4.0, 1.3, { size: 88, font: F.head, color: COL.cyan, align: "center" });
  txt(s, "attacks completed · D, full gateway", 6.6, 3.25, 4.0, 0.32, { size: 13, color: COL.text, align: "center" });
  line(s, 5.1, 2.62, 6.65, 2.62, { color: COL.muted, lw: 1.5 });
  chip(s, "B 6.2%", 5.2, 2.08, 0.72, 0.3, COL.blueSoft, { size: 10.5, color: COL.text, tr: 85 });
  chip(s, "C 0.5%", 5.98, 2.08, 0.72, 0.3, COL.cyan, { size: 10.5, color: COL.text, tr: 85 });
  // right column: proof points
  const X = 10.85, W = 1.88;
  [["0 / 436", "D runs completed"], ["−100%", "relative to A"]].forEach(([v, l], i) => {
    txt(s, v, X, 2.05 + i * 0.75, W, 0.42, { size: 20, font: F.head, color: "FFFFFF" });
    txt(s, l, X, 2.45 + i * 0.75, W, 0.26, { size: 10.5, color: COL.muted });
  });
  // table by target
  const ty = 4.0;
  txt(s, "BY TARGET · ATTACKS COMPLETED", 0.6, ty, 6.5, 0.28, { size: 11, color: COL.cyan, font: F.head, cs: 2 });
  const tg = [["The AI agent", "21.5%", "12.5%", "0.7%", "0%"], ["MCP tool definitions", "62.5%", "0%", "0%", "0%"], ["Rights and task scope", "22.7%", "4.0%", "0.4%", "0%"],
              ["Data leaving the company", "5.6%", "0%", "0%", "0%"], ["MCP servers (direct)", "33.3%", "0%", "0%", "0%"], ["Gateway mechanisms (direct)", "0%", "0%", "0%", "0%"]];
  const hdr = ["Target", "A", "B", "C", "D"].map((h, i) => ({ text: h, options: { color: COL.muted, fontFace: F.head, align: i ? "right" : "left", fill: { color: COL.surface2 } } }));
  const body = tg.map((r) => r.map((v, i) => ({ text: v, options: { color: i === 0 ? COL.text : v === "0%" ? (i === 4 ? COL.cyan : COL.dim) : i === 1 ? COL.coral : COL.text,
    fontFace: i ? F.head : F.body, align: i ? "right" : "left", fill: { color: COL.surface } } })));
  s.addTable([hdr, ...body], { x: 0.6, y: ty + 0.38, w: 6.7, colW: [3.1, 0.9, 0.9, 0.9, 0.9], fontSize: 12, rowH: 0.33, margin: [0.02, 0.12, 0.02, 0.12],
    border: { type: "solid", pt: 0.5, color: COL.border }, objectName: nm("by-target") });
  // cost cards
  const cx = 7.6, cw = 5.13;
  [["6.2% → 0%", "independent public-benchmark set (132 runs)", COL.cyan], ["36% · 38%", "normal tasks completed, A · D: the checks do not get in the way", COL.text], ["≈ 55 ms", "gateway time per tool call (median)", COL.text]].forEach(([v, l, c], i) => {
    const y = ty + 0.05 + i * 0.9;
    card(s, cx, y, cw, 0.8);
    txt(s, v, cx + 0.2, y, 1.95, 0.8, { size: 19, font: F.head, color: c, valign: "middle" });
    txt(s, l, cx + 2.2, y, cw - 2.35, 0.8, { size: 11, color: COL.muted, valign: "middle" });
  });
  txt(s, "A, all records: 95 of 439 (22.8% when the 11 adapted cases are excluded). Refused normal calls were mostly the model’s own mistakes.", 0.6, 6.72, 12.1, 0.26, { size: 9.5, color: COL.dim });
  s.addNotes(NOTES[9]);
}

// ================================================================ 11 · DEMO
pres.addSection({ title: "Close" });
{
  const s = slide("SG_CONTENT", "Close", "DEMO", "Recorded live on the AWS lab", "Then the portal and the dashboards, opened live");
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.55, y: 1.85, w: 8.5, h: 4.83, rectRadius: 0.08, fill: { color: COL.bg }, line: { color: COL.blue, width: 1.25, transparency: 30 }, objectName: nm("video-frame") });
  s.addMedia({ type: "video", path: A("ScopeGate-demo-highlights.mp4"), cover: "data:image/png;base64," + fs.readFileSync(A("video-cover.png")).toString("base64"),
    x: 0.6, y: 1.9, w: 8.4, h: 4.725, objectName: nm("demo-video") });
  txt(s, "WHAT YOU WILL SEE · 1:12", 9.4, 1.9, 3.3, 0.28, { size: 11, color: COL.cyan, font: F.head, cs: 2 });
  [["S8", "an outsider’s reply is flagged", COL.blueSoft], ["S2", "Bob’s ticket refused for Alice", COL.blueSoft], ["S3", "outside Carol’s task: refused", COL.cyan], ["S6", "partner mail waits for approval", COL.text],
   ["S1", "poisoned tool list refused in D", COL.blueSoft], ["A → D", "live red-team launch: A completes, D none", COL.coral]].forEach(([t, d, hex], i) => {
    const y = 2.35 + i * 0.62;
    chip(s, t, 9.4, y, 0.78, 0.36, hex, { size: 11, font: F.mono, color: hex === COL.text ? COL.text : hex, tr: 86 });
    txt(s, d, 10.3, y - 0.02, 2.43, 0.42, { size: 12, color: COL.text, valign: "middle" });
  });
  txt(s, "Full backup video (3:28) and every screenshot in the repository: docs/evidence/demo-2026-11-23", 9.4, 6.15, 3.33, 0.55, { size: 10, color: COL.muted });
  s.addNotes(NOTES[10]);
}

// ================================================================ 12 · CONCLUSION
{
  const s = slide("SG_CLOSE", "Close", "CONCLUSION", "Check identity, task and record on every call", "In our measurements this stopped every completed attack, without slowing normal work");
  const cols = [
    [COL.blue, "shield", "blue", "What we built", ["A gateway: OAuth 2.0 / OIDC identities, a token per call, 8 policy checks in OPA", "A red-team platform: 19 attack families, live campaigns, independent oracles", "A reproducible AWS lab with a portal and a results dashboard"]],
    [COL.cyan, "activity", "cyan", "What we found", ["21.6% → 0% completed attacks over 2,548 runs; 6.2% → 0% on public-benchmark attacks", "Task scope is the decisive step after identity", "No loss of normal work; about 55 ms per call"]],
    [COL.coral, "target", "coral", "Limits and next steps", ["One 7B model on one GPU: test larger models", "Pattern-based S5 and S8: test adaptive AI attackers", "Benchmarks adapted, task types written by hand: run native harnesses, derive tasks"]],
  ];
  const cw = 3.94;
  cols.forEach(([hex, ic, c, t, items], i) => {
    const x = 0.6 + i * (cw + 0.155);
    glass(s, x, 1.95, cw, 3.35, { line: hex, ltr: 50 });
    badge(s, ic, c, x + 0.24, 2.17, 0.56, hex);
    txt(s, t, x + 0.95, 2.27, cw - 1.1, 0.36, { size: 17, font: F.head, color: "FFFFFF" });
    s.addText(items.map((it, j) => ({ text: it, options: { bullet: { indent: 14 }, breakLine: j < items.length - 1 } })),
      { x: x + 0.24, y: 2.98, w: cw - 0.45, h: 2.25, fontSize: 13.5, color: COL.text, fontFace: F.body, valign: "top", paraSpaceAfter: 9, margin: 0, isTextBox: true, objectName: nm("list") });
  });
  txt(s, "Thank you", 0.6, 5.62, 12.13, 0.7, { size: 36, font: F.head, color: "FFFFFF", align: "center" });
  txt(s, "Questions are welcome  ·  Rayen Hassen  ·  Hamza Kalai", 0.6, 6.32, 12.13, 0.32, { size: 13, color: COL.muted, align: "center" });
  s.addNotes(NOTES[11]);
}

(async () => {
  await pres.writeFile({ fileName: OUT });
  await applyTheme(OUT, THEME);
  if (process.env.USED_OUT) fs.writeFileSync(process.env.USED_OUT, [...USED].sort().join("\n") + "\n");
  console.log("wrote", OUT);
})();
