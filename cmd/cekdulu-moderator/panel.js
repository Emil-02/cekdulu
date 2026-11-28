"use strict";
const el = id => document.getElementById(id);
const size = 20;
let offset = 0;
let selected = null;
let generation = 0;
async function request(path, options) {
  const response = await fetch(path, options);
  if (!response.ok) {
    if (response.status === 409) throw new Error("Laporan sudah diputuskan. Muat ulang antrean.");
    throw new Error("Permintaan gagal (HTTP " + response.status + "). Periksa sambungan dan akses moderator.");
  }
  return response.json();
}
function item(list, child) {
  const li = document.createElement("li");
  li.append(child);
  list.append(li);
}
async function queue(message = "") {
  const version = ++generation;
  selected = null;
  el("detail").hidden = true;
  el("list").replaceChildren();
  el("prev").disabled = !offset;
  el("next").disabled = true;
  el("status").textContent = "Memuat antrean…";
  try {
    const data = await request("/reports?status=pending&limit=" + (size+1) + "&offset=" + offset);
    if (version !== generation) return;
    const rows = data.reports || [];
    for (const report of rows.slice(0,size)) {
      const button = document.createElement("button");
      button.textContent = report.display + " · " + report.category;
      button.onclick = () => openReport(report.id);
      item(el("list"),button);
    }
    el("next").disabled = rows.length <= size;
    el("status").textContent = [message, rows.length ? "" : "Tidak ada laporan pada halaman ini."].filter(Boolean).join(" ");
  } catch (error) { if(version === generation) el("status").textContent = error.message; }
}
async function openReport(id) {
  const version = ++generation;
  selected = null;
  el("detail").hidden = true;
  el("status").textContent = "Memuat laporan…";
  try {
    const report = await request("/reports/" + encodeURIComponent(id));
    if (version !== generation) return;
    el("title").textContent = report.display;
    el("meta").textContent = [report.category,report.id,report.status].join(" · ");
    el("description").textContent = report.description;
    el("evidence").replaceChildren();
    for (const evidence of report.evidence || []) {
      const a = document.createElement("a");
      a.href = "/reports/" + encodeURIComponent(id) + "/evidence/" + encodeURIComponent(evidence.id);
      a.textContent = "Unduh bukti · " + evidence.mime;
      item(el("evidence"),a);
    }
    if (!el("evidence").children.length) item(el("evidence"),"Tidak ada lampiran.");
    selected = report.status === "pending" ? id : null;
    el("approve").disabled = el("reject").disabled = !selected;
    el("note").value = "";
    el("detail").hidden = false;
    el("status").textContent = "";
  } catch (error) { if(version === generation) el("status").textContent = error.message; }
}
async function decide(action) {
  if (!selected) return;
  const version = generation;
  el("approve").disabled = el("reject").disabled = true;
  try {
    await request("/reports/" + encodeURIComponent(selected) + "/" + action, {
      method: "POST", headers: {"Content-Type":"application/json"}, body:JSON.stringify({note:el("note").value})
    });
    if (version === generation) await queue(action === "approve" ? "Laporan disetujui." : "Laporan ditolak.");
  } catch (error) {
    if(version === generation) { el("status").textContent = error.message; el("approve").disabled = el("reject").disabled = false; }
  }
}
el("refresh").onclick = () => queue();
el("prev").onclick = () => {offset=Math.max(0,offset-size);queue();};
el("next").onclick = () => {offset+=size;queue();};
el("approve").onclick = () => decide("approve");
el("reject").onclick = () => decide("reject");
queue();
