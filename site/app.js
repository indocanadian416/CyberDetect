/* CyberDetect site. Reads hunts.json (built from hunts/*.md by scripts/build_site_index.py). */
(() => {
  "use strict";

  const PAGE = 18;
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmtDate = (iso, opts = { month: "short", day: "numeric", year: "numeric" }) => {
    if (!iso) return "";
    const d = new Date(iso + "T00:00:00Z");
    return isNaN(d) ? iso : d.toLocaleDateString("en-US", { ...opts, timeZone: "UTC" });
  };
  const topCat = (c) => c.split(" (")[0].split(" / ")[0].trim();
  const TAG_CLASS = { "KEV": "t-kev", "Ransomware": "t-ransomware", "OT / ICS": "t-ot", "IOCs": "t-ioc", "CVE Sweep": "t-sweep" };

  const state = { all: [], view: [], shown: PAGE, q: "", plats: new Set(), tags: new Set(), cat: "", sort: "new", repo: "indocanadian416/CyberDetect", branch: "main" };
  const ghUrl = (h) => `https://github.com/${state.repo}/blob/${state.branch}/hunts/${encodeURIComponent(h.file)}`;
  const rawUrl = (h) => `https://raw.githubusercontent.com/${state.repo}/${state.branch}/hunts/${encodeURIComponent(h.file)}`;

  /* ---------- load ---------- */
  async function load() {
    $("#results").innerHTML = Array.from({ length: 6 }, () => '<div class="skel" aria-hidden="true"></div>').join("");
    try {
      const res = await fetch("hunts.json", { cache: "no-cache" });
      if (!res.ok) throw new Error(res.status);
      const data = await res.json();
      state.repo = data.repo || state.repo;
      state.branch = data.branch || state.branch;
      state.all = data.hunts.map((h) => ({
        ...h,
        hay: [h.id, h.title, h.summary, h.category, h.threat, h.tags.join(" "), h.platforms.join(" "), h.cves.join(" "),
              h.techniques.map((t) => t.id + " " + t.name).join(" ")].join(" ").toLowerCase(),
      }));
      init(data);
    } catch (e) {
      $("#results").innerHTML = `<div class="empty"><b>The hunt index could not be loaded.</b>Browse every hunt directly in the <a class="grad" href="https://github.com/${state.repo}/tree/main/hunts">repository</a>.</div>`;
      $("#count").textContent = "";
    }
  }

  function init(data) {
    const h = state.all;
    const cves = new Set(h.flatMap((x) => x.cves));
    const tech = new Set(h.flatMap((x) => x.techniques.map((t) => t.id)));
    const stats = { hunts: h.length, kql: sum(h, "kql"), cql: sum(h, "cql"), cves: cves.size, tech: tech.size };
    $$("[data-stat]").forEach((el) => countUp(el, stats[el.dataset.stat]));

    const latest = h.reduce((a, b) => (b.date > a.date || (b.date === a.date && b.num > a.num) ? b : a), h[0]);
    if (latest) $("#updated").textContent = `Latest hunt ${latest.id} · ${fmtDate(latest.date)}`;

    // categories (top-level), most common first
    const cats = tally(h.map((x) => topCat(x.category)));
    $("#cat").insertAdjacentHTML("beforeend", cats.map(([c, n]) => `<option value="${esc(c)}">${esc(c)} (${n})</option>`).join(""));

    renderCoverage(h, cats);
    readUrl();
    bind();
    apply();
    openFromHash();
  }

  const sum = (arr, k) => arr.reduce((a, x) => a + (x[k] || 0), 0);
  const tally = (arr) => Object.entries(arr.reduce((m, v) => ((m[v] = (m[v] || 0) + 1), m), {})).sort((a, b) => b[1] - a[1]);

  function countUp(el, target) {
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) { el.textContent = target.toLocaleString(); return; }
    const t0 = performance.now(), dur = 900;
    const step = (t) => {
      const p = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - p, 3);
      el.textContent = Math.round(target * e).toLocaleString();
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  /* ---------- filtering ---------- */
  function apply() {
    const terms = state.q.toLowerCase().split(/\s+/).filter(Boolean);
    let v = state.all.filter((h) =>
      terms.every((t) => h.hay.includes(t)) &&
      [...state.plats].every((p) => h.platforms.includes(p)) &&
      [...state.tags].every((t) => h.tags.includes(t)) &&
      (!state.cat || topCat(h.category) === state.cat));
    const by = {
      new: (a, b) => (b.date.localeCompare(a.date)) || b.num - a.num,
      old: (a, b) => (a.date.localeCompare(b.date)) || a.num - b.num,
      id: (a, b) => b.num - a.num,
    }[state.sort];
    state.view = v.sort(by);
    render();
    writeUrl();
    const active = state.q || state.plats.size || state.tags.size || state.cat;
    $("#clear").hidden = !active;
  }

  function hl(text, terms) {
    let out = esc(text);
    for (const t of terms) {
      if (t.length < 2) continue;
      const re = new RegExp("(" + esc(t).replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + ")", "ig");
      out = out.replace(/(<[^>]*>)|([^<]+)/g, (m, tag, txt) => tag || txt.replace(re, "<mark>$1</mark>"));
    }
    return out;
  }

  function card(h, terms) {
    const tags = h.tags.map((t) => `<span class="tag ${TAG_CLASS[t] || ""}">${esc(t)}</span>`).join("");
    const cves = h.cves.slice(0, 3).map((c) => `<span class="tag">${hl(c, terms)}</span>`).join("") + (h.cves.length > 3 ? `<span class="tag">+${h.cves.length - 3} CVEs</span>` : "");
    const q = [h.kql ? `${h.kql} KQL` : "", h.cql ? `${h.cql} CQL` : ""].filter(Boolean).join(" · ");
    return `<article class="card">
      <div class="card-top"><span class="cd">${esc(h.id)}</span><span>${fmtDate(h.date)}</span></div>
      <h3><a href="${ghUrl(h)}" target="_blank" rel="noopener" title="Open ${esc(h.id)} queries in the repository">${hl(h.title, terms)}</a></h3>
      <span class="cat">${esc(h.category)}</span>
      <p class="sum">${hl(h.summary, terms)}</p>
      ${tags || cves ? `<div class="meta">${tags}${cves}</div>` : ""}
      <div class="card-foot">
        <div class="plats">${h.platforms.map((p) => `<span>${p}</span>`).join("")}${q ? `<span>${q}</span>` : ""}</div>
        <div class="card-actions">
          <button class="mini" data-preview="${esc(h.id)}" aria-label="Preview ${esc(h.id)} queries">Preview</button>
          <a class="mini go" href="${ghUrl(h)}" target="_blank" rel="noopener" aria-label="Open ${esc(h.id)} in the repository">Query →</a>
        </div>
      </div>
    </article>`;
  }

  function render() {
    const terms = state.q.toLowerCase().split(/\s+/).filter(Boolean);
    const list = state.view.slice(0, state.shown);
    const n = state.view.length;
    $("#count").textContent = n === state.all.length ? `${n} hunts` : `${n} of ${state.all.length} hunts match`;
    if (!n) {
      $("#results").innerHTML = `<div class="empty"><b>No hunts match these filters.</b>Try a CVE number (CVE-2026-142748), a technique (T1190), a product (Fortinet, Veeam) or a CD number.<br><button class="btn btn-ghost btn-sm" data-reset>Clear filters</button></div>`;
    } else {
      $("#results").innerHTML = list.map((h) => card(h, terms)).join("");
    }
    const more = $("#more");
    more.hidden = state.shown >= n;
    more.textContent = `Show more hunts (${n - Math.min(n, state.shown)} left)`;
  }

  /* ---------- URL state ---------- */
  function readUrl() {
    const p = new URLSearchParams(location.search);
    state.q = p.get("q") || "";
    state.cat = p.get("cat") || "";
    state.sort = p.get("sort") || "new";
    (p.get("platform") || "").split(",").filter(Boolean).forEach((x) => state.plats.add(x));
    (p.get("focus") || "").split(",").filter(Boolean).forEach((x) => state.tags.add(x));
    $("#q").value = state.q;
    $("#cat").value = state.cat;
    $("#sort").value = state.sort;
    syncChips();
  }
  function writeUrl() {
    const p = new URLSearchParams();
    if (state.q) p.set("q", state.q);
    if (state.cat) p.set("cat", state.cat);
    if (state.sort !== "new") p.set("sort", state.sort);
    if (state.plats.size) p.set("platform", [...state.plats].join(","));
    if (state.tags.size) p.set("focus", [...state.tags].join(","));
    const qs = p.toString();
    history.replaceState(null, "", location.pathname + (qs ? "?" + qs : "") + location.hash);
  }
  function syncChips() {
    $$("[data-plat]").forEach((b) => b.setAttribute("aria-pressed", state.plats.has(b.dataset.plat)));
    $$("[data-tag]").forEach((b) => b.setAttribute("aria-pressed", state.tags.has(b.dataset.tag)));
  }
  function reset() {
    state.q = ""; state.cat = ""; state.plats.clear(); state.tags.clear(); state.shown = PAGE;
    $("#q").value = ""; $("#cat").value = "";
    syncChips(); apply();
  }

  /* ---------- events ---------- */
  function bind() {
    let t;
    $("#q").addEventListener("input", (e) => { clearTimeout(t); t = setTimeout(() => { state.q = e.target.value.trim(); state.shown = PAGE; apply(); }, 120); });
    $("#cat").addEventListener("change", (e) => { state.cat = e.target.value; state.shown = PAGE; apply(); });
    $("#sort").addEventListener("change", (e) => { state.sort = e.target.value; apply(); });
    $$("[data-plat]").forEach((b) => b.addEventListener("click", () => toggle(state.plats, b.dataset.plat)));
    $$("[data-tag]").forEach((b) => b.addEventListener("click", () => toggle(state.tags, b.dataset.tag)));
    $("#clear").addEventListener("click", reset);
    $("#more").addEventListener("click", () => { state.shown += PAGE; render(); });
    document.addEventListener("click", (e) => {
      const pv = e.target.closest("[data-preview]");
      if (pv) { openHunt(pv.dataset.preview, pv); return; }
      if (e.target.closest("[data-reset]")) reset();
      const f = e.target.closest("[data-filter-q]");
      if (f) {
        state.q = f.dataset.filterQ; $("#q").value = state.q; state.shown = PAGE; apply();
        $("#library").scrollIntoView();
      }
      const fc = e.target.closest("[data-filter-cat]");
      if (fc) {
        state.cat = fc.dataset.filterCat; $("#cat").value = state.cat; state.shown = PAGE; apply();
        $("#library").scrollIntoView();
      }
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "/" && !/input|textarea|select/i.test(document.activeElement.tagName) && $("#drawer").hidden) {
        e.preventDefault(); $("#q").focus();
      }
      if (e.key === "Escape" && !$("#drawer").hidden) closeDrawer();
      if (e.key === "Tab" && !$("#drawer").hidden) trap(e);
    });
    $("#d-close").addEventListener("click", closeDrawer);
    $("#scrim").addEventListener("click", closeDrawer);
    $("#d-link").addEventListener("click", () => copy(location.href, $("#d-link"), "Link copied"));
    window.addEventListener("hashchange", openFromHash);
  }
  function toggle(set, v) { set.has(v) ? set.delete(v) : set.add(v); state.shown = PAGE; syncChips(); apply(); }

  /* ---------- coverage ---------- */
  function renderCoverage(h, cats) {
    // weekly cadence (weeks start Monday, UTC)
    const weekStart = (iso) => { const d = new Date(iso + "T00:00:00Z"); const k = (d.getUTCDay() + 6) % 7; d.setUTCDate(d.getUTCDate() - k); return d; };
    const dated = h.filter((x) => x.date);
    if (dated.length) {
      const counts = {};
      dated.forEach((x) => { const k = weekStart(x.date).toISOString().slice(0, 10); counts[k] = (counts[k] || 0) + 1; });
      const keys = Object.keys(counts).sort();
      const weeks = [];
      for (let d = new Date(keys[0] + "T00:00:00Z"); d.toISOString().slice(0, 10) <= keys[keys.length - 1]; d.setUTCDate(d.getUTCDate() + 7)) {
        const k = d.toISOString().slice(0, 10); weeks.push([k, counts[k] || 0]);
      }
      const shown = weeks.slice(-14);
      const max = Math.max(...shown.map((w) => w[1]), 1);
      const el = $("#weeks");
      el.setAttribute("aria-label", "Hunts per week: " + shown.map(([k, n]) => `week of ${fmtDate(k, { month: "short", day: "numeric" })}, ${n}`).join("; "));
      el.innerHTML = shown.map(([k, n]) => `<div class="wk" title="Week of ${fmtDate(k)}: ${n} hunts"><span class="wk-v">${n}</span><div class="wk-bar" style="height:${Math.max(4, (n / max) * 120)}px"></div><span class="wk-l">${fmtDate(k, { month: "short", day: "numeric" })}</span></div>`).join("");
    }

    const techCount = {}, techName = {};
    h.forEach((x) => x.techniques.forEach((t) => { techCount[t.id] = (techCount[t.id] || 0) + 1; if (t.name && !techName[t.id]) techName[t.id] = t.name; }));
    const top = Object.entries(techCount).sort((a, b) => b[1] - a[1]).slice(0, 8);
    const tmax = top[0] ? top[0][1] : 1;
    $("#tech-bars").innerHTML = top.map(([id, n]) => `<li><button class="bar-row" data-filter-q="${id}" aria-label="${id} ${esc(techName[id] || "")}: ${n} hunts. Show these hunts"><span class="lbl"><code>${id}</code>${esc(techName[id] || "")}</span><span class="val">${n}</span><span class="bar-track"><span class="bar-fill" style="display:block;width:${(n / tmax) * 100}%"></span></span></button></li>`).join("");

    const ctop = cats.slice(0, 8);
    const cmax = ctop[0] ? ctop[0][1] : 1;
    $("#cat-bars").classList.add("cats");
    $("#cat-bars").innerHTML = ctop.map(([c, n]) => `<li><button class="bar-row" data-filter-cat="${esc(c)}" aria-label="${esc(c)}: ${n} hunts. Show these hunts"><span class="lbl">${esc(c)}</span><span class="val">${n}</span><span class="bar-track"><span class="bar-fill" style="display:block;width:${(n / cmax) * 100}%"></span></span></button></li>`).join("");
  }

  /* ---------- drawer ---------- */
  let lastFocus = null;
  function openFromHash() {
    const m = location.hash.match(/^#hunt\/(CD-\d+)$/i);
    if (m) openHunt(m[1].toUpperCase());
  }
  async function openHunt(id, trigger) {
    const h = state.all.find((x) => x.id === id);
    if (!h) return;
    lastFocus = trigger || document.activeElement;
    if (location.hash !== "#hunt/" + id) history.replaceState(null, "", location.pathname + location.search + "#hunt/" + id);
    $("#d-id").textContent = `${h.id} · ${fmtDate(h.date)}`;
    $("#d-title").textContent = h.title;
    $("#d-gh").href = ghUrl(h);
    const facts = `<dl class="facts">
      <dt>Hunts for</dt><dd>${esc(h.summary)}</dd>
      <dt>Category</dt><dd>${esc(h.category)}</dd>
      ${h.techniques.length ? `<dt>MITRE ATT&amp;CK</dt><dd>${h.techniques.map((t) => `<a href="https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/" target="_blank" rel="noopener">${t.id}</a>${t.name ? " " + esc(t.name) : ""}`).join(", ")}</dd>` : ""}
      ${h.threat ? `<dt>Threat / CVE</dt><dd>${esc(h.threat)}</dd>` : ""}
      <dt>Platforms</dt><dd>${esc(h.platforms.join(", "))}</dd>
    </dl>`;
    $("#d-body").innerHTML = facts + `<p class="loading">Loading queries…</p>`;
    $("#scrim").hidden = false; $("#drawer").hidden = false;
    document.body.style.overflow = "hidden";
    $("#d-close").focus();
    try {
      const r = await fetch(rawUrl(h));
      if (!r.ok) throw new Error(r.status);
      const md = await r.text();
      if ($("#d-title").textContent !== h.title) return;
      $("#d-body").innerHTML = facts + renderMd(md);
      $$("#d-body .copy").forEach((b) => b.addEventListener("click", () => copy(b.closest(".code").querySelector("pre").innerText, b, "Copied")));
    } catch {
      $(".loading", $("#d-body")).innerHTML = `Could not load the queries here. <a href="${ghUrl(h)}" target="_blank" rel="noopener">Open ${esc(h.id)} in the repository</a>.`;
    }
  }
  function closeDrawer() {
    $("#scrim").hidden = true; $("#drawer").hidden = true;
    document.body.style.overflow = "";
    history.replaceState(null, "", location.pathname + location.search);
    if (lastFocus && document.contains(lastFocus)) lastFocus.focus();
  }
  function trap(e) {
    const f = $$('#drawer a[href], #drawer button, #drawer [tabindex]:not([tabindex="-1"])').filter((x) => !x.hidden && x.offsetParent !== null);
    if (!f.length) return;
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }

  function inline(s) {
    let out = esc(s);
    out = out.replace(/`([^`]+)`/g, "<code>$1</code>");
    out = out.replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");
    out = out.replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
    return out;
  }
  function renderMd(md) {
    const lines = md.split(/\r?\n/);
    let i = 0, html = "", section = "";
    // skip title + header table (shown as facts)
    if (lines[0] && lines[0].startsWith("# ")) i = 1;
    while (i < lines.length && (lines[i].startsWith("|") || !lines[i].trim())) i++;
    while (i < lines.length) {
      const ln = lines[i];
      if (ln.startsWith("```")) {
        const lang = ln.slice(3).trim().toLowerCase();
        const buf = [];
        i++;
        while (i < lines.length && !lines[i].startsWith("```")) buf.push(lines[i++]);
        i++;
        const label = lang === "kql" ? "KQL" : /crowdstrike|cql/.test(section) ? "CQL · CrowdStrike" : (lang || "text").toUpperCase();
        const body = buf.map((l) => { const e = esc(l); return /^\s*(\/\/|#(?!event))/.test(l) ? `<span class="cm">${e}</span>` : e; }).join("\n");
        html += `<div class="code"><div class="code-bar"><span>${esc(label)}</span><button class="copy" type="button">Copy</button></div><pre><code>${body}</code></pre></div>`;
        continue;
      }
      if (ln.startsWith("## ") || ln.startsWith("### ")) {
        section = ln.toLowerCase();
        html += `<h3>${inline(ln.replace(/^#+\s*/, ""))}</h3>`;
        i++; continue;
      }
      if (ln.startsWith("|")) {
        const rows = [];
        while (i < lines.length && lines[i].startsWith("|")) rows.push(lines[i++]);
        const cells = (r) => r.replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
        const body = rows.filter((r) => !/^\|\s*:?-{2,}/.test(r));
        if (body.length) {
          const [head, ...rest] = body;
          html += `<table class="d-tbl"><thead><tr>${cells(head).map((c) => `<th>${inline(c)}</th>`).join("")}</tr></thead><tbody>${rest.map((r) => `<tr>${cells(r).map((c) => `<td>${inline(c)}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
        }
        continue;
      }
      if (/^\s*[-*]\s+/.test(ln)) {
        const items = [];
        while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) items.push(lines[i++].replace(/^\s*[-*]\s+/, ""));
        html += `<ul>${items.map((x) => `<li>${inline(x)}</li>`).join("")}</ul>`;
        continue;
      }
      if (!ln.trim()) { i++; continue; }
      const para = [];
      while (i < lines.length && lines[i].trim() && !/^(```|#|\||\s*[-*]\s)/.test(lines[i])) para.push(lines[i++].replace(/^>\s?/, ""));
      if (para.length) html += `<p>${inline(para.join(" "))}</p>`;
      else i++;
    }
    return html;
  }

  async function copy(text, btn, msg) {
    try {
      await navigator.clipboard.writeText(text);
      const old = btn.textContent; btn.textContent = msg; btn.classList.add("ok");
      setTimeout(() => { btn.textContent = old; btn.classList.remove("ok"); }, 1400);
    } catch { toast("Copy failed. Select the text and copy it manually."); }
  }
  function toast(msg) {
    const t = document.createElement("div"); t.className = "toast"; t.role = "status"; t.textContent = msg;
    document.body.appendChild(t); setTimeout(() => t.remove(), 2200);
  }

  addEventListener("claude:export", (e) => e.detail?.setRows?.("#results", state.view.map((h) => ({
    ID: h.id, Date: h.date, Hunt: h.title, Category: h.category, Platforms: h.platforms.join(", "),
    CVEs: h.cves.join(", "), Techniques: h.techniques.map((t) => t.id).join(", "), Link: ghUrl(h) }))));

  load();
})();
