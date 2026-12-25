"use strict";
// Alerts contain text written by attackers. Everything goes in through textContent, never innerHTML.

const $ = (id) => document.getElementById(id);
const names = {
  sqli: "SQL injection", xss: "Cross-site scripting", path_traversal: "Path traversal",
  command_injection: "Command injection", scanner: "Scanning", brute_force: "Brute force",
  anomaly: "Unusual behaviour",
};
let key = "";
let state = null;
let torn = new Set();
let selected = null;

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

async function api(path, method = "GET") {
  const response = await fetch(path, { method, headers: { "X-API-Key": key } });
  if (response.status === 401) { showLogin(); throw new Error("Wrong API key"); }
  const body = await response.json();
  if (!response.ok) throw new Error(body.detail || `The server answered ${response.status}`);
  return body;
}

function showLogin() {
  try { sessionStorage.removeItem("key"); } catch { /* storage can be blocked */ }
  $("app").hidden = true;
  $("login").hidden = false;
  $("key").focus();
}

const utc = (time) => new Date(time).toISOString().slice(0, 19).replace("T", " ");
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

function drawBatches() {
  $("batches").replaceChildren(...state.batches.map((batch) => {
    const id = batch.chain_batch_id;
    const broken = torn.has(id);
    const item = el("li", undefined, broken ? "torn" : "");
    item.append(
      el("span", broken ? "Seal broken" : id === null ? "Not sealed yet" : "Sealed", "tape"),
      el("strong", id === null ? "Waiting for the chain" : `Batch ${id}`),
      el("small", plural(batch.alert_count, "alert")),
      el("code", `0x${batch.root.slice(0, 20)}…`),
    );
    return item;
  }));
  if (!state.batches.length) $("batches").append(el("li", "No batches yet. Seal alerts to create one."));
}

function drawAlerts() {
  const wanted = $("filter").value;
  const rows = state.alerts.filter((a) => !wanted || a.category === wanted).map((alert) => {
    const row = el("tr");
    row.tabIndex = 0;
    row.setAttribute("aria-selected", String(alert.id === selected));
    row.append(
      el("td", alert.severity, `sev ${alert.severity}`),
      el("td", names[alert.category] || alert.category),
      el("td", alert.source_ip),
      el("td", alert.request_count, "num"),
      el("td", utc(alert.last_seen)),
      el("td", alert.batch === null ? "waiting" : String(alert.batch)),
    );
    const open = () => { selected = alert.id; drawAlerts(); drawPanel(alert); };
    row.addEventListener("click", open);
    row.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
    return row;
  });
  $("alerts").replaceChildren(...rows);
}

function drawPanel(alert) {
  const facts = el("dl");
  for (const [term, value] of [
    ["Source", alert.source_ip], ["Confidence", `${alert.confidence_percent}%`],
    ["Requests", alert.request_count], ["First seen", `${utc(alert.first_seen)} UTC`], ["Last seen", `${utc(alert.last_seen)} UTC`],
    ["Alert ID", alert.id],
  ]) facts.append(el("dt", term), el("dd", String(value)));
  const reasons = el("ul");
  reasons.append(...alert.reasons.map((reason) => el("li", reason)));
  const button = el("button", "Download proof");
  const note = el("p", "", "hint");
  button.disabled = alert.batch === null;
  if (button.disabled) note.textContent = "Seal this alert first to get a proof.";
  button.addEventListener("click", async () => {
    try {
      const proof = await api(`/api/alerts/${encodeURIComponent(alert.id)}/proof`);
      const link = el("a");
      link.href = URL.createObjectURL(new Blob([JSON.stringify(proof, null, 2)], { type: "application/json" }));
      link.download = `${alert.id}.proof.json`;
      link.click();
      URL.revokeObjectURL(link.href);
      note.textContent = "Proof downloaded.";
    } catch (error) { note.textContent = error.message; }
  });
  $("panel").replaceChildren(
    el("h3", names[alert.category] || alert.category), facts,
    el("h4", "Why it was raised"), reasons,
    el("h4", "Sample requests"), ...alert.samples.map((line) => el("pre", line)),
    button, note,
  );
}

function drawStatus(result) {
  torn = new Set(result.findings.map((f) => f.batch));
  $("status").classList.toggle("broken", !result.intact);
  $("headline").textContent = result.intact
    ? result.alerts_checked ? `All ${plural(result.alerts_checked, "alert")} match the chain` : "No sealed evidence yet"
    : "This evidence was changed after it was sealed";
  $("detail").textContent =
    `Checked ${plural(result.batches_checked, "batch").replace("batchs", "batches")} against the blockchain just now. ` +
    (result.pending ? `${plural(result.pending, "alert")} not sealed yet, so not protected yet.` : "No alerts are waiting to be sealed.");
  $("findings").replaceChildren(...result.findings.map((f) => el("li", f.message)));
  $("anchor").disabled = result.pending === 0;
}

async function refresh() {
  state = await api("/api/state");
  const result = await api("/api/verify");
  $("contract").textContent = `Contract ${state.contract} on chain ${state.chain_id}`;
  $("tamper").hidden = !state.demo;
  const current = $("filter").value;
  const types = [...new Set(state.alerts.map((a) => a.category))].sort();
  $("filter").replaceChildren(new Option("all types", ""), ...types.map((t) => new Option(names[t] || t, t)));
  $("filter").value = types.includes(current) ? current : "";
  drawStatus(result);
  drawBatches();
  drawAlerts();
}

function action(id, work) {
  $(id).addEventListener("click", async () => {
    $(id).disabled = true;
    try { await work(); await refresh(); } catch (error) { $("detail").textContent = error.message; }
    if (id !== "anchor") $(id).disabled = false;
  });
}

async function start() {
  try {
    await refresh();
    $("login").hidden = true;
    $("app").hidden = false;
    try { sessionStorage.setItem("key", key); } catch { /* the key is asked for again next time */ }
  } catch (error) {
    if (!$("login").hidden) return;
    $("app").hidden = false;
    $("headline").textContent = "The dashboard could not load";
    $("detail").textContent = error.message;
  }
}

action("verify", async () => {});
action("anchor", () => api("/api/anchor", "POST"));
action("tamper", () => api("/api/demo/tamper", "POST"));
$("filter").addEventListener("change", drawAlerts);
$("login").addEventListener("submit", (event) => { event.preventDefault(); key = $("key").value.trim(); start(); });

const fromLink = new URLSearchParams(location.hash.slice(1)).get("key");
if (fromLink) history.replaceState(null, "", location.pathname); // keep the key out of the address bar
try { key = fromLink || sessionStorage.getItem("key") || ""; } catch { key = fromLink || ""; }
if (key) start(); else showLogin();
