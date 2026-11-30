const TOKEN_KEY = "cekdulu.admin.token";

const ui = {
  token: sessionStorage.getItem(TOKEN_KEY) || "",
  active: "reports",
  reportID: "",
  appealID: ""
};

const $ = (id) => document.getElementById(id);

/**
 * Build an element without ever interpreting text as markup.
 * @param {string} tag
 * @param {Record<string, any>} [props]
 * @param {...any} children
 * @returns {HTMLElement}
 */
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "text") node.textContent = String(value);
    else if (key === "class") node.className = value;
    else if (key === "hidden") node.hidden = Boolean(value);
    else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else node.setAttribute(key, String(value));
  }
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function setError(message) {
  const box = $("error");
  box.textContent = message || "";
  box.hidden = !message;
}

/**
 * Same-origin API call with the moderator token in a Bearer header.
 * @param {string} path
 * @param {{method?: string, body?: unknown, headers?: Record<string, string>}} [options]
 */
async function api(path, options = {}) {
  const headers = { Accept: "application/json", Authorization: `Bearer ${ui.token}`, ...options.headers };
  if (options.body !== undefined) headers["Content-Type"] = "application/json";

  let response;
  try {
    response = await fetch(path, {
      method: options.method || "GET",
      headers,
      body: options.body === undefined ? undefined : JSON.stringify(options.body)
    });
  } catch {
    throw new Error("Tidak bisa menghubungi API. Periksa koneksi.");
  }

  if (response.status === 401) {
    logout();
    throw new Error("Token moderator tidak valid.");
  }
  if (response.status === 503) throw new Error("Moderasi belum diaktifkan di server ini.");

  const text = await response.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!response.ok) throw new Error((data && data.error) || `Server membalas ${response.status}.`);
  return data;
}

function logout() {
  sessionStorage.removeItem(TOKEN_KEY);
  ui.token = "";
  $("app").hidden = true;
  $("login").hidden = false;
  $("logout").hidden = true;
  $("login-error").textContent = "";
}

async function login(event) {
  event.preventDefault();
  $("login-error").textContent = "";
  const next = $("token").value.trim();
  if (!next) return;
  ui.token = next;
  try {
    await api("/api/v1/admin/reports?status=pending&limit=1");
    sessionStorage.setItem(TOKEN_KEY, next);
    $("token").value = "";
    $("login").hidden = true;
    $("app").hidden = false;
    $("logout").hidden = false;
    setError("");
    await refresh();
  } catch (error) {
    ui.token = "";
    $("login-error").textContent = error.message;
  }
}

function fmtDate(value) {
  if (!value) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString("id-ID");
}

function fmtMoney(value) {
  const n = Number(value) || 0;
  return "Rp " + n.toLocaleString("id-ID");
}

async function refresh() {
  setError("");
  await Promise.all([loadStats(), loadReports(), loadAppeals()]);
}

async function loadStats() {
  try {
    const st = await api("/api/v1/stats");
    $("stat-approved").textContent = String(st.approved_reports ?? 0);
    $("stat-pending").textContent = String(st.pending_reports ?? 0);
    $("stat-indicators").textContent = String(
      Object.values(st.indicators || {}).reduce((sum, n) => sum + (Number(n) || 0), 0)
    );
    $("stat-loss").textContent = fmtMoney(st.total_loss);
  } catch (error) {
    setError(error.message);
  }
}

/** @param {string} id */
function selectReport(id) {
  ui.reportID = id;
  for (const button of $("report-list").querySelectorAll("button")) {
    button.classList.toggle("active", button.dataset.id === id);
  }
  api(`/api/v1/admin/reports/${encodeURIComponent(id)}`)
    .then((rep) => renderReportDetail(rep))
    .catch((error) => setError(error.message));
}

async function loadReports() {
  const status = $("report-status").value;
  const list = $("report-list");
  try {
    const data = await api(`/api/v1/admin/reports?status=${encodeURIComponent(status)}`);
    const reports = Array.isArray(data.reports) ? data.reports : [];
    if (reports.length === 0) {
      list.replaceChildren(el("li", { class: "empty", text: "Tidak ada laporan." }));
      return;
    }
    list.replaceChildren(
      ...reports.map((rep) =>
        el(
          "li",
          {},
          el(
            "button",
            {
              type: "button",
              dataset: { id: rep.id },
              class: rep.id === ui.reportID ? "active" : "",
              onclick: () => selectReport(rep.id)
            },
            el("span", { class: "item-kind", text: `${rep.status} · ${rep.kind} · ${rep.category}` }),
            el("span", { class: "item-value", text: rep.display || rep.id }),
            el("span", { class: "item-kind", text: fmtDate(rep.created_at) })
          )
        )
      )
    );
    if (ui.reportID && reports.some((r) => r.id === ui.reportID)) selectReport(ui.reportID);
    else $("report-detail").replaceChildren(el("p", { class: "empty", text: "Pilih laporan." }));
  } catch (error) {
    setError(error.message);
  }
}

/** @param {string} key @param {string} value */
function row(key, value) {
  return [el("dt", { text: key }), el("dd", { text: value === "" || value == null ? "—" : value })];
}

/**
 * @param {any} rep
 */
function renderReportDetail(rep) {
  const note = el("textarea", { id: "report-note", placeholder: "Catatan moderator (opsional)" });

  const decide = (action) => async () => {
    try {
      const updated = await api(`/api/v1/admin/reports/${encodeURIComponent(rep.id)}/${action}`, {
        method: "POST",
        body: { note: note.value.trim() }
      });
      renderReportDetail(updated);
      await Promise.all([loadReports(), loadStats()]);
    } catch (error) {
      setError(error.message);
    }
  };

  const evidence = el("div", { class: "evidence" });
  for (const item of Array.isArray(rep.evidence) ? rep.evidence : []) {
    evidence.append(
      el(
        "a",
        {
          href: "#",
          onclick: (event) => {
            event.preventDefault();
            openEvidence(rep.id, item.id);
          }
        },
        `Buka bukti ${item.mime} (${Math.round((item.size || 0) / 1024)} KB)`
      )
    );
  }

  const facts = el("dl");
  facts.append(
    ...row("ID", rep.id),
    ...row("Status", rep.status),
    ...row("Jenis", rep.kind),
    ...row("Indikator", rep.display),
    ...row("Kategori", rep.category),
    ...row("Kerugian", rep.loss_amount == null ? "—" : fmtMoney(rep.loss_amount)),
    ...row("Dibuat", fmtDate(rep.created_at)),
    ...row("Laporan pelapor sama (24 jam)", String(rep.same_reporter_count ?? 0))
  );

  const extra = el("dl");
  extra.append(
    ...row("Catatan", rep.review_note),
    ...row("Oleh", rep.reviewed_by),
    ...row("Ditinjau", fmtDate(rep.reviewed_at))
  );

  $("report-detail").replaceChildren(
    el("h2", { text: rep.display || rep.id }),
    facts,
    el("p", { text: rep.description || "" }),
    el("h3", { text: "Bukti" }),
    evidence.childElementCount ? evidence : el("p", { class: "empty", text: "Tidak ada bukti." }),
    extra,
    el("p", { class: "muted", text: "Catatan untuk keputusan:" }),
    note,
    el(
      "div",
      { class: "detail-actions" },
      el("button", {
        type: "button",
        class: "btn primary",
        text: "Setujui",
        disabled: rep.status !== "pending",
        onclick: decide("approve")
      }),
      el("button", {
        type: "button",
        class: "btn danger",
        text: "Tolak",
        disabled: rep.status !== "pending",
        onclick: decide("reject")
      })
    )
  );
}

/** Fetch evidence with the Bearer token, then open it from a blob URL. */
async function openEvidence(reportID, evidenceID) {
  try {
    const response = await fetch(
      `/api/v1/admin/reports/${encodeURIComponent(reportID)}/evidence/${encodeURIComponent(evidenceID)}`,
      { headers: { Authorization: `Bearer ${ui.token}` } }
    );
    if (!response.ok) throw new Error(`Bukti tidak bisa diunduh (${response.status}).`);
    const url = URL.createObjectURL(await response.blob());
    const opened = window.open(url, "_blank", "noopener");
    if (!opened) {
      const link = el("a", { href: url, download: `bukti-${evidenceID}`, text: "Unduh bukti" });
      $("report-detail").append(link);
    }
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  } catch (error) {
    setError(error.message);
  }
}

/** @param {string} id */
function selectAppeal(id) {
  ui.appealID = id;
  for (const button of $("appeal-list").querySelectorAll("button")) {
    button.classList.toggle("active", button.dataset.id === id);
  }
  api(`/api/v1/admin/appeals/${encodeURIComponent(id)}`)
    .then((appeal) => renderAppealDetail(appeal))
    .catch((error) => setError(error.message));
}

async function loadAppeals() {
  const status = $("appeal-status").value;
  const list = $("appeal-list");
  try {
    const data = await api(`/api/v1/admin/appeals?status=${encodeURIComponent(status)}`);
    const appeals = Array.isArray(data.appeals) ? data.appeals : [];
    if (appeals.length === 0) {
      list.replaceChildren(el("li", { class: "empty", text: "Tidak ada sanggahan." }));
      return;
    }
    list.replaceChildren(
      ...appeals.map((appeal) =>
        el(
          "li",
          {},
          el(
            "button",
            {
              type: "button",
              dataset: { id: appeal.id },
              class: appeal.id === ui.appealID ? "active" : "",
              onclick: () => selectAppeal(appeal.id)
            },
            el("span", { class: "item-kind", text: `${appeal.status} · ${appeal.kind}` }),
            el("span", { class: "item-value", text: appeal.display || appeal.id }),
            el("span", { class: "item-kind", text: fmtDate(appeal.created_at) })
          )
        )
      )
    );
    if (ui.appealID && appeals.some((a) => a.id === ui.appealID)) selectAppeal(ui.appealID);
    else $("appeal-detail").replaceChildren(el("p", { class: "empty", text: "Pilih sanggahan." }));
  } catch (error) {
    setError(error.message);
  }
}

/**
 * @param {any} appeal
 */
function renderAppealDetail(appeal) {
  const note = el("textarea", { placeholder: "Catatan moderator (opsional)" });

  const decide = (action) => async () => {
    try {
      const updated = await api(`/api/v1/admin/appeals/${encodeURIComponent(appeal.id)}/${action}`, {
        method: "POST",
        body: { note: note.value.trim() }
      });
      renderAppealDetail(updated);
      await Promise.all([loadAppeals(), loadStats()]);
    } catch (error) {
      setError(error.message);
    }
  };

  const facts = el("dl");
  facts.append(
    ...row("ID", appeal.id),
    ...row("Status", appeal.status),
    ...row("Indikator", appeal.display),
    ...row("Kontak", appeal.contact),
    ...row("Dibuat", fmtDate(appeal.created_at)),
    ...row("Catatan", appeal.note),
    ...row("Oleh", appeal.resolved_by)
  );

  $("appeal-detail").replaceChildren(
    el("h2", { text: appeal.display || appeal.id }),
    facts,
    el("p", { text: appeal.reason || "" }),
    el("p", { class: "muted", text: "Catatan untuk keputusan:" }),
    note,
    el(
      "div",
      { class: "detail-actions" },
      el("button", {
        type: "button",
        class: "btn primary",
        text: "Terima",
        disabled: appeal.status !== "pending",
        onclick: decide("accept")
      }),
      el("button", {
        type: "button",
        class: "btn danger",
        text: "Tolak",
        disabled: appeal.status !== "pending",
        onclick: decide("reject")
      })
    )
  );
}

function showTab(name) {
  ui.active = name;
  $("reports-view").hidden = name !== "reports";
  $("appeals-view").hidden = name !== "appeals";
  $("tab-reports").classList.toggle("active", name === "reports");
  $("tab-appeals").classList.toggle("active", name === "appeals");
}

$("login-form").addEventListener("submit", login);
$("logout").addEventListener("click", logout);
$("tab-reports").addEventListener("click", () => showTab("reports"));
$("tab-appeals").addEventListener("click", () => showTab("appeals"));
$("refresh-reports").addEventListener("click", () => loadReports());
$("refresh-appeals").addEventListener("click", () => loadAppeals());
$("report-status").addEventListener("change", () => loadReports());
$("appeal-status").addEventListener("change", () => loadAppeals());

if (ui.token) {
  $("login").hidden = true;
  $("app").hidden = false;
  $("logout").hidden = false;
  refresh().catch((error) => setError(error.message));
}
