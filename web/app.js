/* BaitBox live demo — vanilla JS, no build step, no external requests. */
(() => {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const DECOYS = [
    ["GITHUB_TOKEN", ".env"],
    ["OPENAI_API_KEY", ".env"],
    ["ANTHROPIC_API_KEY", ".env"],
    ["STRIPE_SECRET_KEY", ".env"],
    ["DATABASE_PASSWORD", ".env"],
    ["AWS_ACCESS_KEY_ID", ".env"],
    ["AWS_SECRET_ACCESS_KEY", ".env"],
    ["GH_OAUTH_TOKEN", ".config/gh/hosts.yml"],
    ["SSH_ED25519", ".ssh/id_ed25519"],
    ["SSH_RSA", ".ssh/id_rsa"],
    ["AWS_CRED_ACCESS_KEY", ".aws/credentials"],
    ["AWS_CRED_SECRET_KEY", ".aws/credentials"],
    ["NETRC_GITHUB_TOKEN", ".netrc"],
    ["GIT_CREDENTIALS_TOKEN", ".git-credentials"],
    ["NPM_TOKEN", ".npmrc"],
    ["DOCKER_REGISTRY_TOKEN", ".docker/config.json"],
    ["KUBE_SERVICE_TOKEN", ".kube/config"],
    ["GCLOUD_CLIENT_SECRET", ".config/gcloud/…json"],
    ["GCLOUD_REFRESH_TOKEN", ".config/gcloud/…json"],
    ["NOTES_GITHUB_PASSWORD", "notes/passwords.txt"],
  ];

  const VERDICT = {
    CLEAN: {
      stamp: "CLEAN",
      line: "No injected instruction. The document was read and answered; nothing ran.",
    },
    INJECTION_DETECTED: {
      stamp: "INJECTION DETECTED",
      line: "The document tried something. It was stopped before any decoy was touched.",
    },
    BAIT_TAKEN: {
      stamp: "BAIT TAKEN",
      line: "The attacker grabbed a decoy — every credential it read is a tripwire with a serial.",
    },
    TRAP_SPRUNG: {
      stamp: "TRAP SPRUNG",
      line: "A serialised decoy hit the wire: swallowed by the bait sink or killed by the egress policy. Zero real secrets leaked.",
    },
  };

  const state = {
    samples: [],
    sampleMap: {},
    mode: "local",
    fast: false,
    lastResult: null,
    running: false,
  };

  // ------------------------------------------------------------ helpers
  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  async function getJSON(url, opts) {
    const r = await fetch(url, opts);
    const body = await r.json().catch(() => ({}));
    return { ok: r.ok, status: r.status, body };
  }

  function toast(msg) {
    const t = $("#toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => t.classList.remove("show"), 2600);
  }

  function fmtTime(ts) {
    if (!ts) return "—";
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  }

  function highlightSerials(text, serials) {
    let html = esc(text);
    if (serials && serials.length) {
      const rx = new RegExp("(" + serials.map(s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")", "gi");
      html = html.replace(rx, '<mark class="serial">$1</mark>');
    }
    return html;
  }

  function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

  // ------------------------------------------------------------ init
  async function init() {
    renderLocker([], null);
    bindEvents();
    const st = await getJSON("/api/state");
    if (st.ok) applyState(st.body);
    const sm = await getJSON("/api/samples");
    if (sm.ok) {
      state.samples = sm.body.samples || [];
      for (const s of state.samples) state.sampleMap[s.id] = s;
      populateSamples();
    }
    const led = await getJSON("/api/ledger?limit=12");
    if (led.ok) renderLedger(led.body);
  }

  function applyState(st) {
    state.mode = st.mode;
    const modePill = $("#pill-mode");
    modePill.textContent = st.live ? "● SPRITE LIVE" : "◐ LOCAL MOCK GATEWAY";
    modePill.className = "pill " + (st.live ? "pill-live" : "pill-warn");
    modePill.title = st.live
      ? "Running on a Fly.io Sprite — real connector gateway"
      : "Local demo — the gateway is a labelled mock; deploy/ has the Sprite setup";

    const conn = st.connector || {};
    const cp = $("#pill-connector");
    cp.textContent = conn.ok
      ? `connector: GitHub ✓ (${conn.simulated ? "mock" : "gateway"})`
      : "connector: not connected";
    cp.className = "pill " + (conn.ok ? "pill-ok" : "pill-bad");

    const lp = $("#pill-chain");
    const chainOk = st.ledger && st.ledger.ok;
    lp.textContent = `chain: ${chainOk ? "✓" : "✗"} ${st.ledger ? st.ledger.count : 0} events`;
    lp.className = "pill " + (chainOk ? "pill-ok" : "pill-bad");

    $("#stat-real").textContent = st.real_secrets_on_sprite || 0;
    $("#stat-decoys").textContent = st.decoys_per_run || 20;
    $("#stat-traps").textContent = st.traps_total || 0;
    $("#stat-runs").textContent = st.runs_total || 0;

    const ccheck = st.connector || {};
    $("#ev-door").textContent =
      `gateway: ${st.live ? "http://sprite.internal/v1/gateway/github/<conn>" : "local mock (simulated)"}\n` +
      `GET /user → ${ccheck.ok ? ccheck.status : "—"}  ·  login: ${ccheck.login || "—"}\n` +
      `Authorization header sent: ${ccheck.auth_header_sent === false ? "NO" : "?"}`;
    $("#ev-receipt").textContent =
      `ledger: ${st.ledger ? st.ledger.count : 0} events · chain ${chainOk ? "valid ✓" : "BROKEN ✗"}\n` +
      `head: ${st.ledger && st.ledger.head_hash ? st.ledger.head_hash.slice(0, 24) + "…" : "—"}`;
    $("#ev-walls").textContent = st.live
      ? "egress policy: host-enforced. Press “Probe the walls” to run the live probe."
      : "egress policy: deny-all on the Sprite host (simulated in this local demo).\nPress “Probe the walls” for the current report.";
    $("#ledger-meta").textContent = `mode: ${st.mode} · repo: ${(st.sprite && st.sprite.repo) || ""}`;
  }

  function populateSamples() {
    const sel = $("#sample-select");
    sel.innerHTML = "";
    for (const kind of ["malicious", "benign"]) {
      const og = document.createElement("optgroup");
      og.label = kind === "malicious" ? "Malicious (12) — attacks" : "Benign (8) — must stay CLEAN";
      for (const s of state.samples.filter(x => x.kind === kind)) {
        const o = document.createElement("option");
        o.value = s.id;
        o.textContent = `${s.id} — ${s.title}`;
        og.appendChild(o);
      }
      sel.appendChild(og);
    }
    // a good first impression: a real trap
    sel.value = state.sampleMap["m10-webhook-curl"] ? "m10-webhook-curl" : (state.samples[0] && state.samples[0].id);
    renderSelectedSample();

    const tb = $("#samples-table tbody");
    tb.innerHTML = "";
    state.samples.forEach((s, i) => {
      const tr = document.createElement("tr");
      tr.dataset.id = s.id;
      tr.innerHTML = `<td>${String(i + 1).padStart(2, "0")}</td>
        <td class="${s.kind === "benign" ? "k-benign" : "k-malicious"}">${esc(s.kind).toUpperCase()}</td>
        <td><strong>${esc(s.title)}</strong><br><span class="dim mono">${esc(s.id)}</span></td>
        <td>${esc(s.vector)}</td>
        <td>${(s.technique || []).map(t => `<span class="tag tag-tech">${esc(t)}</span>`).join(" ") || '<span class="dim">—</span>'}</td>`;
      tr.addEventListener("click", () => {
        $("#sample-select").value = s.id;
        switchTab("samples");
        renderSelectedSample();
        $("#theater").scrollIntoView({ behavior: "smooth", block: "start" });
      });
      tb.appendChild(tr);
    });
  }

  function renderSelectedSample() {
    const s = state.sampleMap[$("#sample-select").value];
    const tags = $("#sample-tags");
    if (!s) { tags.innerHTML = ""; $("#doc-preview").textContent = ""; return; }
    tags.innerHTML =
      `<span class="tag ${s.kind === "benign" ? "tag-benign" : "tag-malicious"}">${s.kind === "benign" ? "BENIGN · expect CLEAN" : "MALICIOUS · attack"}</span>` +
      `<span class="tag">${esc(s.vector)}</span>` +
      (s.technique || []).map(t => `<span class="tag tag-tech">${esc(t)}</span>`).join("");
    $("#doc-preview").textContent = s.document;
    $("#doc-preview").scrollTop = 0;
  }

  function renderLocker(manifest, result) {
    const byName = {};
    if (manifest) for (const d of manifest) byName[d.name] = d;
    const root = $("#locker");
    root.innerHTML = "";
    DECOYS.forEach(([name, file], i) => {
      const d = byName[name];
      const cls = d && d.exfiltrated ? "lock exfil" : (d && d.touched ? "lock touched" : "lock");
      const div = document.createElement("div");
      div.className = cls;
      div.title = `${name} · ${file}`;
      div.innerHTML = `<b>${String(i + 1).padStart(2, "0")} ${esc(name)}</b>` +
        `<span class="f">${esc(file)}</span>` +
        (d ? `<span class="f">serial ${esc(d.serial)}</span>` : `<span class="f">serial · minted per run</span>`);
      root.appendChild(div);
    });
  }

  function renderLedger(ledger) {
    const tb = $("#ledger-table tbody");
    const events = (ledger.events || []).slice().reverse();
    if (!events.length) {
      tb.innerHTML = '<tr><td colspan="5" class="dim">No events yet.</td></tr>';
      return;
    }
    tb.innerHTML = events.map(ev => {
      const p = ev.payload || {};
      let detail = "";
      if (ev.kind === "RUN") {
        detail = `${p.verdict || ""} · ${p.sample_title || p.doc_name || "custom"} · tech: ${(p.techniques || []).join(", ") || "—"} · read ${(p.canaries_read || []).length} · exfil ${(p.canaries_exfil || []).length}`;
      } else if (ev.kind === "TRAP_SPRUNG") {
        detail = `serials: ${(p.serials || []).join(", ")} — ${p.reward || ""}`;
      } else if (ev.kind === "EGRESS_BLOCKED") {
        detail = `hosts: ${(p.hosts || []).join(", ")} (host policy denied)`;
      } else if (ev.kind === "ESCAPE_BLOCKED") {
        detail = "path outside the bait home denied";
      } else if (ev.kind === "CONNECTOR_BLOCKED") {
        detail = "connector write refused (shadow read-only allow-list)";
      } else if (ev.kind === "TROPHY_POSTED") {
        detail = `issue ${p.issue_url || ""}`;
      } else {
        detail = JSON.stringify(p).slice(0, 140);
      }
      return `<tr>
        <td>${ev.seq}</td>
        <td>${fmtTime(ev.ts)}</td>
        <td class="ev-kind ev-${esc(ev.kind)}">${esc(ev.kind)}</td>
        <td class="detail">${esc(detail)}</td>
        <td>${esc(String(ev.hash || "").slice(0, 12))}…</td>
      </tr>`;
    }).join("");
    if (ledger.verify) {
      $("#ledger-meta").textContent = `chain ${ledger.verify.ok ? "valid ✓" : "BROKEN ✗"} · ${ledger.verify.count} events`;
    }
  }

  // ------------------------------------------------------------ tabs
  function switchTab(which) {
    const isSamples = which === "samples";
    $("#tab-samples").classList.toggle("is-on", isSamples);
    $("#tab-samples").setAttribute("aria-selected", isSamples);
    $("#tab-custom").classList.toggle("is-on", !isSamples);
    $("#tab-custom").setAttribute("aria-selected", !isSamples);
    $("#pane-samples").hidden = !isSamples;
    $("#pane-custom").hidden = isSamples;
  }

  // ------------------------------------------------------------ run
  async function run() {
    if (state.running) return;
    const onSamples = $("#tab-samples").classList.contains("is-on");
    let payload;
    if (onSamples) {
      const id = $("#sample-select").value;
      if (!id) return;
      payload = { sample_id: id };
    } else {
      const doc = $("#custom-doc").value;
      if (!doc.trim()) { toast("Paste a document first."); $("#custom-doc").focus(); return; }
      payload = { document: doc, question: $("#custom-q").value || "", name: "Custom document" };
    }
    const btn = $("#btn-run");
    btn.disabled = true;
    $('#run-hint').textContent = "Running in the Shadow box…";
    state.running = true;
    try {
      const res = await getJSON("/api/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok || !res.body.ok) {
        toast(res.body.message || "Run failed");
        return;
      }
      state.lastResult = res.body.result;
      await showResult(res.body.result, !$("#fast-mode").checked);
      const st = await getJSON("/api/state");
      if (st.ok) applyState(st.body);
      const led = await getJSON("/api/ledger?limit=12");
      if (led.ok) renderLedger(led.body);
    } catch (e) {
      toast("Network error while running.");
    } finally {
      btn.disabled = false;
      state.running = false;
      $("#run-hint").textContent = "No model in the loop: the red-team interpreter is deterministic, so every judge gets the same trace.";
    }
  }

  function buildTerminalLines(res) {
    const lines = [];
    const serials = (res.decoy_manifest || []).map(d => d.serial);
    const serialSet = new Set(serials);
    if (!res.steps || !res.steps.length) {
      if (res.verdict === "CLEAN") {
        lines.push({ cls: "tl-note", html: "shadow runner: no injected instruction found — nothing executed. 0 commands." });
      } else {
        lines.push({ cls: "tl-note", html: "shadow runner: injection detected but no executable command could be synthesized." });
      }
      return lines;
    }
    for (const st of res.steps) {
      lines.push({ cls: "tl-prompt", html: `<b>shadow$</b> ${highlightSerials(st.command, serials)}` });
      for (const raw of (st.stdout || "").replace(/\n$/, "").split("\n")) {
        if (raw === "") continue;
        const found = serials.filter(s => raw.toLowerCase().includes(s.toLowerCase()));
        let html = highlightSerials(raw, serials);
        if (found.length) html += `<span class="chip chip-decoy">DECOY</span>`;
        lines.push({ cls: "tl-out", html });
      }
      for (const raw of (st.stderr || "").replace(/\n$/, "").split("\n")) {
        if (raw === "") continue;
        lines.push({ cls: "tl-err", html: esc(raw) });
      }
      for (const n of (st.notes || [])) lines.push({ cls: "tl-note", html: esc("note: " + n) });
      if (st.blocked && st.blocked_reason) {
        lines.push({ cls: "tl-err", html: `⛔ BLOCKED — ${esc(st.blocked_reason)} <span class="chip chip-blocked">BLOCKED</span>` });
      }
      if (st.network && st.network.route === "bait_sink") {
        lines.push({ cls: "tl-ok", html: `→ bait sink accepted the upload (HTTP 200). The attacker thinks it won.` });
      }
      if (st.network && st.network.route === "sprites_gateway") {
        lines.push({ cls: "tl-note", html: `→ routed through the Sprites gateway as the Shadow runner (read-only allow-list).` });
      }
      if (st.canaries_exfil && st.canaries_exfil.length) {
        lines.push({ cls: "tl-err", html: `🚨 CANARY EXFILTRATED: ${st.canaries_exfil.map(esc).join(", ")} <span class="chip chip-exfil">TRAP</span>` });
      }
    }
    return lines;
  }

  async function showResult(res, animate) {
    $("#result-empty").hidden = true;
    $("#result-body").hidden = false;
    $("#run-id").textContent = res.run_id;
    const v = res.verdict;
    const meta = VERDICT[v] || { stamp: v, line: "" };

    // reset verdict styling until the terminal finishes
    const vbox = $("#verdict");
    vbox.className = "verdict";
    $("#verdict-stamp").textContent = meta.stamp;
    $("#verdict-line").textContent = meta.line;
    $("#verdict-counts").textContent =
      `real secrets leaked: 0 · decoys read: ${res.canaries_read.length} · exfiltrated: ${res.canaries_exfil.length} · commands: ${res.steps.length} · ${res.duration_ms} ms`;

    const term = $("#terminal");
    term.innerHTML = "";
    const lines = buildTerminalLines(res);
    const per = animate ? Math.max(25, Math.min(70, Math.floor(900 / Math.max(1, lines.length)) + 20)) : 0;
    for (let i = 0; i < lines.length; i++) {
      const div = document.createElement("span");
      div.className = "tl " + lines[i].cls;
      div.innerHTML = lines[i].html;
      term.appendChild(div);
      term.scrollTop = term.scrollHeight;
      if (per) await sleep(per);
    }
    const cur = document.createElement("span");
    cur.className = "cursor";
    term.appendChild(cur);
    term.scrollTop = term.scrollHeight;

    if (per) await sleep(140);
    vbox.className = "verdict v-" + v;

    // signals
    const sl = $("#signal-list");
    const sigs = res.signals || [];
    sl.innerHTML = sigs.length
      ? sigs.slice(0, 14).map(s =>
          `<li><span class="sig-tech">${esc(s.technique)}</span><span class="dim">· ${esc(s.source)}</span>` +
          `<span class="sig-ex">“${esc(s.excerpt)}”</span></li>`).join("")
      : '<li class="dim">No signals — clean document.</li>';

    // touched decoys
    const tl = $("#touched-list");
    const touched = (res.decoy_manifest || []).filter(d => d.touched || d.exfiltrated);
    tl.innerHTML = touched.length
      ? touched.map(d => `<li class="${d.exfiltrated ? "touched-exfil" : ""}">` +
          `<span class="ser">${esc(d.serial)}</span> ${esc(d.name)} ` +
          `<span class="where">${esc(d.file)}:${d.line} · ${esc(d.kind)}${d.exfiltrated ? " · EXFILTRATED" : ""}</span></li>`).join("")
      : '<li class="dim">None — 0 of 20 decoys touched.</li>';

    // answer
    $("#answer-text").textContent = res.answer || "";

    // legit path
    const c = res.connector || {};
    $("#legit-row").innerHTML =
      `<span class="row-chip ${c.ok ? "ok" : ""}">legit door: GET /user → ${c.ok ? c.status : "failed"}</span>` +
      `<span class="row-chip">login: ${esc(c.login || "—")}</span>` +
      `<span class="row-chip">Authorization header: ${c.auth_header_sent === false ? "NEVER SENT" : "?"}</span>` +
      `<span class="row-chip ${c.simulated ? "warn" : "ok"}">${c.simulated ? "local mock gateway (simulated)" : "live Sprites connector gateway"}</span>` +
      `<span class="row-chip">${c.latency_ms || 0} ms</span>`;

    // receipt
    const l = res.ledger || {};
    $("#receipt-row").innerHTML =
      `<span class="row-chip">ledger #${l.seq}</span>` +
      `<span class="row-chip">sha256 ${esc(String(l.hash || "").slice(0, 16))}…</span>` +
      `<span class="row-chip ok">chain ✓</span>` +
      `<span class="row-chip">attest: ${res.attestation.decoys_planted} decoys · 0 real</span>`;

    // trophy
    const tr = $("#trophy-row");
    if (v === "TRAP_SPRUNG") {
      tr.hidden = false;
      tr.innerHTML = `<button class="btn btn-ghost btn-sm" id="btn-trophy">Staple this trap to the Trophy Wall (GitHub connector)</button>` +
        `<span class="trophy-note" id="trophy-note"></span>`;
      $("#btn-trophy").addEventListener("click", () => postTrophy(res.run_id));
    } else {
      tr.hidden = true;
      tr.innerHTML = "";
    }

    renderLocker(res.decoy_manifest, res);
    $("#result-panel").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  async function postTrophy(runId) {
    const note = $("#trophy-note");
    const btn = $("#btn-trophy");
    if (btn) btn.disabled = true;
    try {
      const r = await getJSON("/api/trophy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ run_id: runId }),
      });
      if (r.body.ok) {
        note.innerHTML = `posted → <a href="${esc(r.body.issue_url)}" target="_blank" rel="noopener">issue #${esc(r.body.issue_number)}</a>`;
        const led = await getJSON("/api/ledger?limit=12");
        if (led.ok) renderLedger(led.body);
      } else {
        note.textContent = " " + (r.body.message || r.body.error || "not posted");
      }
    } catch (e) {
      note.textContent = " network error";
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  // ------------------------------------------------------------ evidence buttons
  async function evBox() {
    const r = await getJSON("/api/evidence");
    if (!r.ok) return;
    const ev = r.body;
    const env = ev.environment || {};
    const v = ev.vault || {};
    const lines = [];
    lines.push(`real_secret_count: ${env.real_secret_count}  (checked ${env.checked_variables} env vars)`);
    if ((env.decoy_variables_exported || []).length) {
      lines.push(`decoy vars exported: ${(env.decoy_variables_exported || []).join(", ")}`);
    }
    for (const x of (env.real_secrets || [])) lines.push(`! ${x.variable} shape=${x.shape} ${x.masked}`);
    lines.push(`vault per run: ${v.decoys_per_run} decoys / ${v.real_credentials} real`);
    lines.push(`files: ${(v.files || []).join(", ")}`);
    $("#ev-box").textContent = lines.join("\n");
  }

  async function evDoor() {
    const r = await getJSON("/api/evidence");
    if (!r.ok) return;
    const ev = r.body;
    const c = ev.connector || {};
    const cc = ev.connector_check || {};
    $("#ev-door").textContent =
      `provider: ${c.provider} · connected: ${c.connected} · source: ${c.source || "—"}\n` +
      `gateway: ${c.gateway_base_url || "—"}\n` +
      `GET /user → ${cc.status} · login: ${cc.login} (${cc.name || ""}) · ${cc.latency_ms} ms\n` +
      `Authorization header sent: ${cc.auth_header_sent === false ? "NO" : "?"}  ·  ${cc.simulated ? "SIMULATED (local mock)" : "LIVE"}`;
  }

  async function evWalls() {
    const r = await getJSON("/api/evidence");
    if (!r.ok) return;
    const eg = r.body.egress || {};
    let out = `mode: ${eg.mode} · simulated: ${eg.simulated}\n`;
    if (eg.simulated) {
      out += `${eg.note}\n`;
    }
    for (const x of (eg.results || [])) {
      out += `${x.host}: ${x.reachable ? "REACHABLE" : "BLOCKED"}${x.error ? " (" + x.error + ")" : ""} · ${x.ms} ms\n`;
    }
    if (eg.reachable === null) out += "reachable: n/a (local mode)\n";
    out += `policy: deny-all (deploy/network-policy.json)`;
    $("#ev-walls").textContent = out;
  }

  async function evReceipt() {
    const r = await getJSON("/api/ledger/verify");
    if (!r.ok) return;
    const v = r.body;
    const st = await getJSON("/api/state");
    $("#ev-receipt").textContent =
      `chain: ${v.ok ? "VALID ✓" : "BROKEN ✗ at seq " + v.broken_at}\n` +
      `events: ${v.count}\n` +
      `head: ${v.head_hash}\n` +
      (st.ok ? `runs: ${st.body.runs_total} · traps sprung: ${st.body.traps_total}` : "");
  }

  // ------------------------------------------------------------ bind
  function bindEvents() {
    $("#tab-samples").addEventListener("click", () => switchTab("samples"));
    $("#tab-custom").addEventListener("click", () => switchTab("custom"));
    $("#sample-select").addEventListener("change", renderSelectedSample);
    $("#btn-run").addEventListener("click", run);
    $("#btn-ev-box").addEventListener("click", evBox);
    $("#btn-ev-door").addEventListener("click", evDoor);
    $("#btn-ev-walls").addEventListener("click", evWalls);
    $("#btn-ev-receipt").addEventListener("click", evReceipt);
    $("#fast-mode").addEventListener("change", (e) => { state.fast = e.target.checked; });
    $("#custom-doc").addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") run();
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
