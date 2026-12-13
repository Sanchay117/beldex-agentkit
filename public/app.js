import { initOrbitalCanvas } from "/orbital-canvas.js";

const orbital = initOrbitalCanvas();

let isPaused = false;
let currentTrace = null;
let currentTab = "summary";
let activeToolName = "beldex_get_balance";
let sandboxPusdcId = "";

const SAMPLE_MCP_ARGS = {
  beldex_daemon_info: {},
  beldex_get_balance: {},
  beldex_list_tokens: { offset: 0, count: 10 },
  beldex_get_token_info: { token_id: "" },
  beldex_resolve_bns: { name: "research-oracle.bdx" },
  beldex_policy_status: { asset: "BDX" },
  beldex_send_private_payment: {
    to: "research-oracle.bdx",
    amount_display: "1.25",
    asset: "BDX",
    flash: true,
    proof_message: "mcp-studio-invoice-01",
    reason: "MCP Studio interactive payment",
  },
  beldex_verify_tx_proof: {
    txid: "",
    address: "",
    signature: "",
    message: "",
  },
  beldex_verify_reserve_proof: {
    address: "",
    signature: "",
    message: "",
  },
  beldex_verify_agent_card: { card: {} },
  beldex_x402_fetch: {
    url: `${window.location.origin}/api/x402/research`,
    method: "GET",
    reason: "MCP Studio x402 call",
  },
};

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function setPipeline(states, verdictText, verdictClass) {
  const nodes = document.querySelectorAll(".pipe-node");
  nodes.forEach((node) => {
    const key = node.getAttribute("data-step");
    node.classList.remove("pass", "warn", "fail");
    if (states[key]) {
      node.classList.add(states[key]);
    }
  });
  const badge = document.getElementById("pipelineVerdict");
  badge.textContent = verdictText;
  badge.className = `verdict-badge ${verdictClass}`;

  const stageTag = document.getElementById("stageStatusTag");
  stageTag.textContent = verdictText.toUpperCase();
}

function renderSummary(data) {
  const box = document.getElementById("traceSummaryView");
  if (!data) {
    box.innerHTML = '<div class="empty-state">Select any scenario above to inspect the live cryptographic trace.</div>';
    return;
  }

  const cards = [];

  if (data.scenario === "replay-attack") {
    cards.push({ k: "Scenario", v: "Anti-Replay Proof Reuse Test", cls: "" });
    cards.push({ k: "HTTP Status", v: `${data.httpStatus} (Blocked: ${data.blocked})`, cls: data.blocked ? "good" : "bad" });
    cards.push({ k: "Replayed TXID", v: data.replayed_txid, full: true });
    cards.push({ k: "Server Rejection Reason", v: data.server_response?.error || "Rejected", cls: "bad", full: true });
  } else if (data.card && data.verification) {
    cards.push({ k: "BNS Identity", v: data.card.bns_name, cls: "good" });
    cards.push({ k: "Verification", v: data.verification.valid ? "VALID (Ed25519 + Daemon BNS)" : "INVALID", cls: data.verification.valid ? "good" : "bad" });
    cards.push({ k: "RFC 7693 BLAKE2b-256 Hash", v: data.verification.bnsRecord?.name_hash || "-", full: true });
    cards.push({ k: "Verified Wallet Address", v: data.card.wallet_address, full: true });
  } else {
    const decision = data.policyDecision?.status || (data.ok ? "ALLOW" : "BLOCKED");
    cards.push({
      k: "Outcome",
      v: data.ok ? "HTTP 200 UNLOCKED" : `HTTP ${data.httpStatus} (${decision})`,
      cls: data.ok ? "good" : decision === "NEEDS_HUMAN_APPROVAL" ? "warn" : "bad",
    });
    cards.push({
      k: "BNS Binding Verified",
      v: data.bnsVerified === true ? "YES (Daemon bns_resolve)" : data.bnsVerified === false ? "NO / UNLISTED" : "N/A",
      cls: data.bnsVerified ? "good" : "warn",
    });
    if (data.challenge) {
      cards.push({ k: "Invoice ID", v: data.challenge.invoice_id });
      cards.push({ k: "Asset / Atomic Amount", v: `${data.challenge.asset === "BDX" ? "BDX" : "HF-PROTO Token"} (${data.challenge.amount_atomic})` });
    }
    if (data.txHash) {
      cards.push({ k: "Confidential Flash TX Hash", v: data.txHash, cls: "good", full: true });
    }
    if (data.proofSignature) {
      cards.push({ k: "Cryptographic OutProofV2 Signature", v: `${data.proofSignature.slice(0, 72)}...`, full: true });
    }
    if (data.error) {
      cards.push({ k: "Gate / Firewall Message", v: data.error, cls: decision === "NEEDS_HUMAN_APPROVAL" ? "warn" : "bad", full: true });
    }
    if (data.responseBody?.data) {
      cards.push({
        k: "Unlocked Private Payload",
        v: JSON.stringify(data.responseBody.data),
        cls: "good",
        full: true,
      });
    }
  }

  box.innerHTML = cards
    .map(
      (c) => `
      <div class="kv-card ${c.full ? "full" : ""}">
        <div class="kv-k">${escapeHtml(c.k)}</div>
        <div class="kv-v ${c.cls || ""}">${escapeHtml(c.v)}</div>
      </div>`
    )
    .join("");
}

function updateTraceDisplay(data) {
  currentTrace = data;
  renderSummary(data);
  document.getElementById("traceRawView").textContent = JSON.stringify(data, null, 2);
}

window.setTraceTab = function setTraceTab(tab) {
  currentTab = tab;
  document.getElementById("tabSummary").classList.toggle("active", tab === "summary");
  document.getElementById("tabRaw").classList.toggle("active", tab === "raw");
  document.getElementById("traceSummaryView").classList.toggle("hidden", tab !== "summary");
  document.getElementById("traceRawView").classList.toggle("hidden", tab !== "raw");
};

window.copyTrace = async function copyTrace() {
  if (!currentTrace) return;
  await navigator.clipboard.writeText(JSON.stringify(currentTrace, null, 2));
};

async function refreshState() {
  const res = await fetch("/api/playground/state");
  const data = await res.json();

  sandboxPusdcId = data.pusdc_token_id || "";
  SAMPLE_MCP_ARGS.beldex_get_token_info = { token_id: sandboxPusdcId };
  SAMPLE_MCP_ARGS.beldex_get_balance = { token_id: sandboxPusdcId };
  if (data.oracle_agent_card) {
    SAMPLE_MCP_ARGS.beldex_verify_agent_card = { card: data.oracle_agent_card };
  }
  const argsBox = document.getElementById("mcpArgsInput");
  if (argsBox && argsBox.value.trim() === "{}" && activeToolName === "beldex_get_balance") {
    argsBox.value = JSON.stringify(SAMPLE_MCP_ARGS.beldex_get_balance, null, 2);
  }

  document.getElementById("statBdx").textContent = `${data.balances.bdx} BDX`;
  document.getElementById("statPusdc").textContent = `${data.balances.pUSDC} pUSDC`;
  document.getElementById("statBudget").textContent = `${data.policy.remaining_bdx} BDX`;
  document.getElementById("heightChip").textContent = `BLOCK #${Number(data.daemon.height).toLocaleString()}`;
  document.getElementById("daemonLabel").textContent = `HF-PROTO v${data.daemon.hard_fork || 22} SANDBOX`;

  const maxWin = Number(data.policy.max_window_bdx || 50);
  const remWin = Number(data.policy.remaining_bdx || 0);
  const pct = maxWin > 0 ? Math.max(0, Math.min(100, (remWin / maxWin) * 100)) : 0;
  document.getElementById("budgetFill").style.width = `${pct}%`;

  document.getElementById("maxTxInput").value = data.policy.max_per_tx_bdx;
  document.getElementById("humanInput").value = data.policy.human_threshold_bdx;

  isPaused = data.policy.paused;
  const pauseBtn = document.getElementById("pauseBtn");
  pauseBtn.textContent = isPaused ? "Kill Switch: PAUSED" : "Kill Switch: OFF";
  pauseBtn.classList.toggle("active", isPaused);

  document.getElementById("allowlistChips").innerHTML = (data.policy.allowed_recipients || [])
    .map((r) => `<span class="mini-pill">${escapeHtml(r)}</span>`)
    .join("");

  const auditList = document.getElementById("auditList");
  if (!data.audit.length) {
    auditList.innerHTML = '<div class="empty-state">No transfers evaluated yet.</div>';
  } else {
    auditList.innerHTML = data.audit
      .slice(-10)
      .reverse()
      .map((entry) => {
        const cls =
          entry.decision === "ALLOW"
            ? "allow"
            : entry.decision === "NEEDS_HUMAN_APPROVAL"
              ? "warn"
              : "deny";
        return `
        <div class="audit-row">
          <div class="audit-top">
            <span class="sc-tag ${cls}">${escapeHtml(entry.decision)}</span>
            <span class="sc-price">${escapeHtml(entry.recipientBns || entry.recipientAddress.slice(0, 14) + "...")}</span>
          </div>
          <div class="audit-reason">${escapeHtml(entry.reasons.join("; "))}</div>
          ${entry.txHash ? `<div class="audit-reason"><code>tx: ${escapeHtml(entry.txHash.slice(0, 22))}...</code></div>` : ""}
        </div>`;
      })
      .join("");
  }

  const chips = document.getElementById("mcpToolChips");
  chips.innerHTML = data.mcp_tools
    .map(
      (t) =>
        `<button class="mini-pill ${t.name === activeToolName ? "active" : ""}" onclick="selectMcpTool('${escapeHtml(t.name)}')" title="${escapeHtml(t.description)}">${escapeHtml(t.name)}</button>`
    )
    .join("");
}

window.runScenario = async function runScenario(name) {
  setPipeline({ challenge: "pass" }, `Running ${name}...`, "neutral");
  const res = await fetch("/api/playground/run-scenario", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ scenario: name }),
  });
  const data = await res.json();
  updateTraceDisplay(data);

  if (name === "replay-attack") {
    setPipeline(
      { challenge: "pass", bns: "pass", policy: "pass", tx: "pass", verify: "fail" },
      "402 REPLAY BLOCKED",
      "deny"
    );
    orbital.pulse("deny");
  } else if (name === "bns-card") {
    setPipeline(
      { bns: data.verification?.valid ? "pass" : "fail" },
      data.verification?.valid ? "BNS CARD VERIFIED" : "CARD INVALID",
      data.verification?.valid ? "allow" : "deny"
    );
    orbital.pulse(data.verification?.valid ? "allow" : "deny");
  } else if (data.ok) {
    setPipeline(
      { challenge: "pass", bns: "pass", policy: "pass", tx: "pass", verify: "pass" },
      "200 PRIVATE SETTLED",
      "allow"
    );
    orbital.pulse("allow");
  } else if (data.policyDecision?.status === "NEEDS_HUMAN_APPROVAL") {
    setPipeline(
      { challenge: "pass", bns: "pass", policy: "warn" },
      "HUMAN APPROVAL REQUIRED",
      "warn"
    );
    orbital.pulse("warn");
  } else {
    setPipeline(
      { challenge: "pass", bns: data.bnsVerified ? "pass" : "warn", policy: "fail" },
      "FIREWALL DENIED",
      "deny"
    );
    orbital.pulse("deny");
  }

  await refreshState();
};

window.savePolicy = async function savePolicy() {
  const maxTxBdx = document.getElementById("maxTxInput").value;
  const humanBdx = document.getElementById("humanInput").value;
  const res = await fetch("/api/playground/policy", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ maxTxBdx, humanBdx, paused: isPaused }),
  });
  updateTraceDisplay(await res.json());
  await refreshState();
};

window.togglePause = async function togglePause() {
  isPaused = !isPaused;
  orbital.pulse(isPaused ? "deny" : "allow");
  await window.savePolicy();
};

window.pickBns = function pickBns(name) {
  document.getElementById("bnsInput").value = name;
  window.resolveBns();
};

window.resolveBns = async function resolveBns() {
  const name = document.getElementById("bnsInput").value;
  const res = await fetch(`/api/playground/bns?name=${encodeURIComponent(name)}`);
  const data = await res.json();
  document.getElementById("bnsOut").textContent = JSON.stringify(data, null, 2);
  orbital.pulse(res.ok ? "allow" : "deny");
};

window.selectMcpTool = function selectMcpTool(name) {
  activeToolName = name;
  document.getElementById("selectedToolName").textContent = name;
  document.getElementById("mcpArgsInput").value = JSON.stringify(
    SAMPLE_MCP_ARGS[name] ?? {},
    null,
    2
  );
  refreshState();
};

window.runMcpTool = async function runMcpTool() {
  const out = document.getElementById("mcpOut");
  let args = {};
  try {
    args = JSON.parse(document.getElementById("mcpArgsInput").value || "{}");
  } catch (err) {
    out.textContent = `Invalid JSON arguments: ${err.message}`;
    return;
  }
  out.textContent = `Calling MCP tool ${activeToolName}...`;
  const res = await fetch("/api/playground/mcp-call", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name: activeToolName, arguments: args }),
  });
  const data = await res.json();
  out.textContent = JSON.stringify(data, null, 2);
  orbital.pulse(data.isError ? "deny" : "allow");
  await refreshState();
};

refreshState();
