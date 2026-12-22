/* Software advisories: the result card, the history view and the Settings pane.
   Every value from an advisory goes through esc() before it reaches the page. */
(() => {
  "use strict";

  const FIRST_ROWS = 5;
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  const date = s => (s ? new Date(s).toLocaleDateString(undefined, { dateStyle: "medium" }) : "");
  const link = (url, text) => (/^https?:\/\//.test(url || "")
    ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(text)}</a>` : "");
  const cves = n => `${n} CVE${n === 1 ? "" : "s"}`;
  const sevClass = s => ({ CRITICAL: "crit", HIGH: "high", MEDIUM: "med" }[s] || "");

  async function call(url, options) {
    const res = await fetch(url, options);
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.error) throw new Error(data.error || `The server answered with ${res.status}.`);
    return data;
  }

  // ── Result card ───────────────────────────────────────────────────────────

  function headline(adv) {
    const c = adv.counts;
    const parts = [];
    if (c.affected) parts.push(`<b>${cves(c.affected)} affect${c.affected === 1 ? "s" : ""} this version.</b>`);
    if (c.needs_verification) parts.push(`${cves(c.needs_verification)} may apply, depending on how it is set up.`);
    if (c.known_exploited) parts.push(`<b class="adv-kev">${c.known_exploited} known to be exploited in attacks.</b>`);
    if (!parts.length) parts.push("No published CVE in the data lists this version as affected.");
    return parts.join(" ");
  }

  function row(item) {
    const kev = item.known_exploited;
    const outcome = item.outcome === "affected" ? "Affected"
      : item.outcome === "unknown" ? "Unknown" : "Needs verification";
    return `<div class="adv-row">
      <div class="adv-row-head">
        <span class="sev-chip ${sevClass(item.severity)}">${esc(item.severity || "No rating")}${item.score ? " " + esc(item.score) : ""}</span>
        <span class="adv-outcome">${outcome}</span>
        ${kev ? `<span class="sev-chip crit" title="In the CISA Known Exploited Vulnerabilities catalog since ${esc(kev.date_added)}">Known exploited</span>` : ""}
        ${link(item.advisory_url, item.cve) || esc(item.cve)}
      </div>
      <div class="adv-title">${esc(item.title)}</div>
      ${item.fixed_in?.length ? `<div><b>Fixed in</b> ${esc(item.fixed_in.join(", "))}</div>` : ""}
      <div class="adv-why">${esc(item.evidence)}</div>
      ${item.conditions ? `<details><summary>Conditions from the vendor</summary><p>${esc(item.conditions)}</p></details>` : ""}
    </div>`;
  }

  function changes(adv) {
    const c = adv.changes;
    if (!c) return "";
    const parts = [["new", "New"], ["revised", "Revised"], ["no_longer_listed", "No longer listed"]]
      .filter(([key]) => c[key].length)
      .map(([key, label]) => `<b>${label}:</b> ${esc(c[key].join(", "))}.`);
    return `<div class="alert">${parts.length
      ? `Since ${esc(date(c.since))}: ${parts.join(" ")}`
      : `No change since ${esc(date(c.since))}.`}</div>`;
  }

  function versionForm(adv, prompt) {
    return `<form class="adv-version">
      <label>${esc(prompt)}
        <input class="input" name="version" autocomplete="off" maxlength="40"
          placeholder="${esc(adv.example || adv.version || "Full release")}" />
      </label>
      <button class="btn-outline" type="submit">Check version</button>
      <span class="adv-error" role="alert"></span>
    </form>`;
  }

  function csv(adv) {
    const cell = v => {
      const s = String(v ?? "");
      return `"${(/^[=+\-@\t\r]/.test(s) ? "'" + s : s).replace(/"/g, '""')}"`;
    };
    const head = ["cve", "outcome", "known_exploited_since", "severity", "score", "title", "product",
      "version", "fixed_in", "conditions", "evidence", "advisory_url", "record_sha256"];
    const lines = [...adv.items, ...adv.unknown].map(i => [i.cve, i.outcome, i.known_exploited?.date_added,
      i.severity, i.score, i.title, adv.product_label, adv.version, (i.fixed_in || []).join(", "),
      i.conditions, i.evidence, i.advisory_url, i.sha256]);
    return [head, ...lines].map(l => l.map(cell).join(",")).join("\r\n");
  }

  function save(text, name) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
    a.download = name;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  /* Draw one result. `onUpdate` gets the new result after a version is typed. */
  function render(el, adv, auditId, onUpdate) {
    if (!el) return;
    el.classList.toggle("hidden", !adv);
    if (!adv) { el.innerHTML = ""; return; }

    let body;
    if (adv.status !== "checked") {
      body = `<div class="alert alert-warning">${esc(adv.note)}</div>`
        + (adv.status === "unknown_version"
          ? versionForm(adv, `${adv.product_label} version`)
          : `<button class="btn-outline adv-retry" type="button">Check again</button><span class="adv-error" role="alert"></span>`);
    } else {
      const snap = adv.snapshot;
      const from = adv.version_source === "entered" ? "typed in" : "read from the config";
      const hidden = adv.items.length - FIRST_ROWS;
      body = `
        ${snap.stale ? `<div class="alert alert-warning">This data was last checked on ${esc(date(snap.checked_at))}, more than 7 days earlier. Newer CVEs may be missing.</div>` : ""}
        <p class="adv-headline">${esc(adv.product_label)} ${esc(adv.version)} (${from}). ${headline(adv)}</p>
        ${changes(adv)}
        <div>${adv.items.slice(0, FIRST_ROWS).map(row).join("")}</div>
        <div class="adv-rest hidden">${adv.items.slice(FIRST_ROWS).map(row).join("")}</div>
        <div class="adv-actions">
          ${hidden > 0 ? `<button class="btn-outline adv-more" type="button">Show ${hidden} more</button>` : ""}
          ${adv.items.length + adv.unknown.length ? `<button class="btn-outline adv-csv" type="button">Download CSV</button>` : ""}
          <button class="btn-outline adv-retry" type="button">Check again</button>
          <span class="adv-error" role="alert"></span>
        </div>
        ${adv.unknown.length ? `<details><summary>${cves(adv.unknown.length)} with no clear answer for this version</summary>
          <p>The published records do not say whether this release is affected. Check the vendor's advisory.</p>
          ${adv.unknown.map(row).join("")}</details>` : ""}
        <details><summary>Wrong version?</summary>${versionForm(adv, `${adv.product_label} version`)}</details>
        <p class="adv-source">Not part of the security score. Data checked ${esc(date(snap.checked_at))}.
          Sources: ${link(snap.cve_source, "CVE Program")} and ${link("https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "CISA known exploited list")} ${esc(snap.kev_version)}.
          <span title="SHA-256 of the data used">Data ID ${esc(snap.digest.slice(0, 12))}</span></p>`;
    }
    el.innerHTML = `<div class="section-head"><h2>Software advisories</h2></div>${body}`;

    const check = async (version, source) => {
      const error = source.querySelector(".adv-error") || el.querySelector(".adv-error");
      const button = source.querySelector("button") || source;
      button.disabled = true;
      error.textContent = "";
      try {
        const next = await call("/advisories/check", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            audit_id: auditId,
            product: adv.product,
            features: adv.features,
            observed_version: adv.observed_version,
            version: version || (adv.version_source === "entered" ? adv.version : ""),
          }),
        });
        render(el, next, auditId, onUpdate);
        onUpdate?.(next);
      } catch (err) {
        error.textContent = err.message;
        button.disabled = false;
      }
    };
    el.querySelectorAll(".adv-version").forEach(form => form.addEventListener("submit", e => {
      e.preventDefault();
      check(form.elements.version.value.trim(), form);
    }));
    el.querySelectorAll(".adv-retry").forEach(b => b.addEventListener("click", () => check("", b)));
    el.querySelector(".adv-more")?.addEventListener("click", e => {
      el.querySelector(".adv-rest").classList.remove("hidden");
      e.target.remove();
    });
    el.querySelector(".adv-csv")?.addEventListener("click", () => save(csv(adv), `advisories_${adv.product}_${adv.version}.csv`));
  }

  // ── History ───────────────────────────────────────────────────────────────

  function historyChip(adv) {
    if (!adv?.counts) return "";
    const c = adv.counts;
    const n = c.affected + c.needs_verification;
    return `<span class="sev-chip ${c.known_exploited ? "crit" : ""}" title="${c.affected} affected, ${c.needs_verification} to verify, ${c.known_exploited} known exploited">${cves(n)}</span>`;
  }

  async function openArchived(id) {
    const modal = $("advisoryModal");
    const body = $("advisoryModalBody");
    body.textContent = "Loading…";
    modal.classList.remove("hidden");
    try {
      const entry = await call(`/archive/${encodeURIComponent(id)}`);
      render(body, entry.advisories || {
        status: "unknown_version", product_label: "Software",
        note: "This audit was saved before advisories were checked. Enter the version to check it now.",
      }, id);
    } catch (err) {
      body.textContent = err.message;
    }
  }

  const closeModal = () => $("advisoryModal")?.classList.add("hidden");
  $("advisoryModalClose")?.addEventListener("click", closeModal);
  $("advisoryModal")?.addEventListener("click", e => { if (e.target.id === "advisoryModal") closeModal(); });
  document.addEventListener("keydown", e => { if (e.key === "Escape") closeModal(); });

  // ── Settings ──────────────────────────────────────────────────────────────

  let timer = null;

  function showStatus(s) {
    const lines = [];
    if (s.refreshing) lines.push("Downloading now. The first download is several hundred MB and can take a few minutes.");
    if (s.available) {
      lines.push(`${s.records} firewall CVEs, last checked ${date(s.checked_at)}. CISA list ${s.kev_version}.`);
      if (s.stale) lines.push("This data is more than 7 days old.");
    } else if (!s.refreshing) {
      lines.push("No data yet.");
    }
    lines.push(s.refresh_enabled ? "Updates every day." : "Daily updates are turned off by CASHEL_ADVISORY_REFRESH. Import a file instead.");
    $("advStatus").textContent = lines.join(" ");
    $("advStatusError").textContent = s.last_error || "";
    $("advStatusError").classList.toggle("hidden", !s.last_error);
    $("advRefreshBtn").disabled = s.refreshing;
    $("advExportBtn").classList.toggle("hidden", !s.available);
  }

  const showError = err => {
    $("advStatusError").textContent = err.message;
    $("advStatusError").classList.remove("hidden");
  };

  async function loadStatus() {
    clearTimeout(timer);
    try {
      const s = await call("/advisories/status");
      showStatus(s);
      const visible = $("spane-advisories").classList.contains("active");
      if (s.refreshing && visible) timer = setTimeout(loadStatus, 3000);
    } catch (err) {
      showError(err);
    }
  }

  $("advRefreshBtn")?.addEventListener("click", async () => {
    $("advRefreshBtn").disabled = true;
    try {
      await call("/advisories/refresh", { method: "POST" });
      timer = setTimeout(loadStatus, 700);
    } catch (err) {
      showError(err);
      $("advRefreshBtn").disabled = false;
    }
  });
  $("advImportFile")?.addEventListener("change", async e => {
    const body = new FormData();
    body.append("file", e.target.files[0]);
    e.target.value = "";
    try { showStatus(await call("/advisories/import", { method: "POST", body })); } catch (err) { showError(err); }
  });

  window.CashelAdvisories = { render, historyChip, openArchived, loadStatus };
})();
