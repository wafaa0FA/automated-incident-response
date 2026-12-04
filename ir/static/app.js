"use strict";
const $ = (id) => document.getElementById(id);
const msg = (t, bad = false) => { const m = $("msg"); m.textContent = t; m.className = bad ? "msg-bad" : ""; };
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
const cell = (tr, text, cls = "") => { const td = el("td", cls, text == null || text === "" ? "-" : String(text)); tr.appendChild(td); return td; };
let selected = null;

async function api(url, opts) {
  const r = await fetch(url, opts);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.detail || ("HTTP " + r.status));
  return data;
}
const post = (url, body) => api(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

async function refresh() {
  const rows = await api("/api/incidents");
  const body = $("list"); body.replaceChildren();
  rows.forEach((r) => {
    const tr = document.createElement("tr");
    tr.tabIndex = 0; tr.style.cursor = "pointer";
    cell(tr, r.id, "nw"); cell(tr, r.title); cell(tr, r.subject);
    cell(tr, r.severity, (r.severity === "critical" || r.severity === "high" ? "bad" : "") + " nw");
    cell(tr, r.status, "nw");
    tr.addEventListener("click", () => show(r.id));
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") show(r.id); });
    body.appendChild(tr);
  });
  const m = await api("/api/metrics");
  $("metrics").textContent = `Total ${m.total} · adapter ${m.adapter_mode} · adapter calls ${m.adapter_calls}`;
}

function draw(t) {
  const box = $("detail"); box.replaceChildren(); box.hidden = false; $("empty").hidden = true;
  box.appendChild(el("h3", "", `#${t.id} ${t.title}`));
  box.appendChild(el("p", "legend", `Subject ${t.subject}${t.protected ? " (protected asset)" : ""} · severity ${t.severity} · status ${t.status} · opened by ${t.opened_by}` + (t.minutes_to_contain != null ? ` · contained in ${t.minutes_to_contain} min` : "")));
  box.appendChild(el("strong", "", "Playbook"));
  t.steps.forEach((s) => {
    const div = el("div", "step " + s.kind);
    div.appendChild(el("div", "", `${s.step_key} (${s.kind}) - ${s.state}${s.approver ? " · approved by " + s.approver : ""}${s.result ? " · " + s.result : ""}`));
    div.appendChild(el("div", "legend", s.text));
    if (s.kind === "contain" && s.state === "pending") {
      const b = el("button", "", "Approve (second person)");
      b.addEventListener("click", () => act("approve", s.step_key, "analyst.two"));
      div.appendChild(b);
    }
    if (s.state !== "done" && (s.kind !== "contain" || s.state === "approved")) {
      const b = el("button", "", s.kind === "contain" ? "Run contain step" : "Mark done");
      b.addEventListener("click", () => act("complete", s.step_key, "analyst.one"));
      div.appendChild(b);
    }
    box.appendChild(div);
  });
  if (!["closed", "escalated"].includes(t.status)) {
    const row = el("div", "row");
    const reason = el("input"); reason.placeholder = "Escalation reason"; reason.maxLength = 300; reason.setAttribute("aria-label", "Escalation reason");
    const b = el("button", "", "Escalate");
    b.addEventListener("click", async () => {
      try { await post(`/api/incidents/${t.id}/escalate`, { actor: "analyst.one", text: reason.value }); msg("Escalated."); await show(t.id); await refresh(); }
      catch (e) { msg(e.message, true); }
    });
    row.append(reason, b); box.appendChild(row);
    const lessons = el("input"); lessons.placeholder = "Lessons learned (required to close)"; lessons.maxLength = 2000; lessons.setAttribute("aria-label", "Lessons learned");
    const c = el("button", "", "Close incident");
    c.addEventListener("click", async () => {
      try { await post(`/api/incidents/${t.id}/close`, { actor: "analyst.one", text: lessons.value }); msg("Closed."); await show(t.id); await refresh(); }
      catch (e) { msg(e.message, true); }
    });
    const row2 = el("div", "row"); row2.append(lessons, c); box.appendChild(row2);
  }
  box.appendChild(el("strong", "", "Audit trail"));
  const ul = el("ul", "audit");
  t.audit.forEach((a) => ul.appendChild(el("li", "", `${a.at} · ${a.actor} · ${a.action} · ${a.detail}`)));
  box.appendChild(ul);
}

async function show(id) {
  selected = id;
  try { draw(await api(`/api/incidents/${id}`)); } catch (e) { msg(e.message, true); }
}

async function act(kind, step, actor) {
  try { await post(`/api/incidents/${selected}/${kind}`, { step, actor }); msg(`${step} ${kind === "approve" ? "approved" : "recorded"}.`); await show(selected); await refresh(); }
  catch (e) { msg(e.message, true); }
}

$("open").addEventListener("click", async () => {
  try {
    const t = await post("/api/incidents", { analyst: $("analyst").value, alert_type: $("type").value, subject: $("subject").value });
    msg(`Incident #${t.id} opened (${t.severity}).`);
    await refresh(); await show(t.id);
  } catch (e) { msg(e.message, true); }
});

refresh().catch(() => msg("Could not load incidents.", true));
