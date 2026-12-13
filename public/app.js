let isPaused = false;
let showRaw = false;
let lastData = null;
let activeTool = "beldex_get_balance";
let sandboxPusdcId = "";
let oracleCard = null;

const SAMPLE_ARGS = {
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
    proof_message: "invoice-01",
    reason: "MCP interactive transfer",
  },
  beldex_verify_tx_proof: { txid: "", address: "", signature: "", message: "" },
  beldex_verify_reserve_proof: { address: "", signature: "", message: "" },
  beldex_verify_agent_card: { card: {} },
  beldex_x402_fetch: {
    url: `${window.location.origin}/api/x402/research`,
    method: "GET",
    reason: "MCP x402 call",
  },
};

function esc(v) {
  return String(v ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function setSteps(map) {
  document.querySelectorAll("#stepBar .step").forEach((el) => {
    const key = el.getAttribute("data-step");
    el.classList.remove("pass", "warn", "fail");
    if (map[key]) el.classList.add(map[key]);
  });
}

function renderFlowSummary(data) {
  const container = document.getElementById("flowSummary");
  const approveBar = document.getElementById("approveBar");
  approveBar.classList.add("hidden");

  if (!data) {
    container.innerHTML =
      '<div class="placeholder">Select an action above to run a confidential x402-bdx request.</div>';
    return;
  }

  const rows = [];

  if (data.scenario === "replay-attack") {
    rows.push(["Status", `HTTP ${data.httpStatus} (Replay rejected)`, "bad"]);
    rows.push(["Replayed TX", data.replayed_txid, ""]);
    rows.push(["Reason", data.server_response?.error || "Already redeemed", "bad"]);
  } else {
    const decision = data.policyDecision?.status;
    if (data.ok) {
      rows.push(["Status", "200 OK · Verified via check_tx_proof", "good"]);
    } else if (decision === "NEEDS_HUMAN_APPROVAL") {
      rows.push(["Status", "Paused · Human approval required", "warn"]);
      approveBar.classList.remove("hidden");
    } else {
      rows.push(["Status", `Blocked (${decision || data.httpStatus})`, "bad"]);
    }

    if (data.challenge) {
      const recipient = data.challenge.recipient_bns
        ? `${data.challenge.recipient_bns}${data.bnsVerified ? " (daemon verified)" : ""}`
        : `${data.challenge.recipient_address.slice(0, 20)}...`;
      rows.push(["Recipient", recipient, data.bnsVerified ? "good" : ""]);
      const assetLabel = data.challenge.asset === "BDX" ? "BDX" : "pUSDC";
      rows.push(["Amount", `${data.challenge.amount_atomic} atomic (${assetLabel})`, ""]);
    }

    if (data.txHash) {
      rows.push(["TX Hash", data.txHash, "good"]);
    }
    if (data.proofSignature) {
      rows.push(["Proof", `${data.proofSignature.slice(0, 56)}...`, ""]);
    }
    if (data.error) {
      rows.push(["Detail", data.error, decision === "NEEDS_HUMAN_APPROVAL" ? "warn" : "bad"]);
    }
    if (data.responseBody?.data) {
      rows.push(["Payload", JSON.stringify(data.responseBody.data), "good"]);
    }
  }

  container.innerHTML = rows
    .map(
      ([k, v, cls]) =>
        `<div class="kv-row"><div class="kv-k">${esc(k)}</div><div class="kv-v ${cls}">${esc(v)}</div></div>`
    )
    .join("");
}

function updateFlow(data) {
  lastData = data;
  renderFlowSummary(data);
  document.getElementById("flowRaw").textContent = JSON.stringify(data, null, 2);
}

window.switchTab = function switchTab(tab) {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-tab") === tab);
  });
  ["flow", "firewall", "mcp"].forEach((name) => {
    document.getElementById(`pane-${name}`).classList.toggle("hidden", name !== tab);
  });
  document.getElementById("rawToggleBtn").classList.toggle("hidden", tab !== "flow");
};

window.toggleRaw = function toggleRaw() {
  showRaw = !showRaw;
  document.getElementById("rawToggleBtn").classList.toggle("active", showRaw);
  document.getElementById("flowRaw").classList.toggle("hidden", !showRaw);
  document.getElementById("flowSummary").classList.toggle("hidden", showRaw);
};

async function refreshState() {
  const res = await fetch("/api/playground/state");
  const data = await res.json();

  sandboxPusdcId = data.pusdc_token_id || "";
  oracleCard = data.oracle_agent_card || null;
  SAMPLE_ARGS.beldex_get_token_info = { token_id: sandboxPusdcId };
  SAMPLE_ARGS.beldex_get_balance = { token_id: sandboxPusdcId };
  if (oracleCard) SAMPLE_ARGS.beldex_verify_agent_card = { card: oracleCard };

  document.getElementById("daemonLabel").textContent = `HF-PROTO v${data.daemon.hard_fork || 22} Sandbox`;
  document.getElementById("statBdx").textContent = `${data.balances.bdx} BDX`;
  document.getElementById("statPusdc").textContent = `${data.balances.pUSDC} pUSDC`;
  document.getElementById("statBudget").textContent = `${data.policy.remaining_bdx} BDX left`;

  document.getElementById("maxTxInput").value = data.policy.max_per_tx_bdx;
  document.getElementById("humanInput").value = data.policy.human_threshold_bdx;
  document.getElementById("allowlistText").textContent =
    (data.policy.allowed_recipients || []).join(", ") || "Any";

  isPaused = data.policy.paused;
  const pauseBtn = document.getElementById("pauseBtn");
  pauseBtn.textContent = isPaused ? "Kill Switch: PAUSED" : "Kill Switch: OFF";
  pauseBtn.classList.toggle("active-kill", isPaused);

  const auditEl = document.getElementById("auditList");
  if (!data.audit.length) {
    auditEl.innerHTML = '<div class="placeholder">No policy decisions recorded yet.</div>';
  } else {
    auditEl.innerHTML = data.audit
      .slice(-10)
      .reverse()
      .map((entry) => {
        const cls =
          entry.decision === "ALLOW"
            ? "badge-allow"
            : entry.decision === "NEEDS_HUMAN_APPROVAL"
              ? "badge-warn"
              : "badge-deny";
        return `<div class="audit-line">
          <span class="${cls}">${esc(entry.decision)}</span>
          <span>${esc(entry.recipientBns || entry.recipientAddress.slice(0, 14) + "...")}</span>
          <span style="color:var(--muted)">${esc(entry.reasons[0] || "")}</span>
        </div>`;
      })
      .join("");
  }

  const select = document.getElementById("mcpSelect");
  if (!select.options.length) {
    select.innerHTML = data.mcp_tools
      .map((t) => `<option value="${esc(t.name)}">${esc(t.name)}</option>`)
      .join("");
    select.value = activeTool;
    document.getElementById("mcpArgsInput").value = JSON.stringify(
      SAMPLE_ARGS[activeTool] ?? {},
      null,
      2
    );
  }
}

window.runScenario = async function runScenario(scenario) {
  window.switchTab("flow");
  setSteps({ challenge: "pass" });

  const res = await fetch("/api/playground/run-scenario", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ scenario }),
  });
  const data = await res.json();
  updateFlow(data);

  if (scenario === "replay-attack") {
    setSteps({ challenge: "pass", bns: "pass", policy: "pass", tx: "pass", verify: "fail" });
  } else if (data.ok) {
    setSteps({ challenge: "pass", bns: "pass", policy: "pass", tx: "pass", verify: "pass" });
  } else if (data.policyDecision?.status === "NEEDS_HUMAN_APPROVAL") {
    setSteps({ challenge: "pass", bns: "pass", policy: "warn" });
  } else {
    setSteps({ challenge: "pass", bns: data.bnsVerified ? "pass" : "warn", policy: "fail" });
  }

  await refreshState();
};

window.savePolicy = async function savePolicy() {
  const maxTxBdx = document.getElementById("maxTxInput").value;
  const humanBdx = document.getElementById("humanInput").value;
  await fetch("/api/playground/policy", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ maxTxBdx, humanBdx, paused: isPaused }),
  });
  await refreshState();
};

window.togglePause = async function togglePause() {
  isPaused = !isPaused;
  await window.savePolicy();
};

window.resolveBns = async function resolveBns() {
  const name = document.getElementById("bnsInput").value;
  const res = await fetch(`/api/playground/bns?name=${encodeURIComponent(name)}`);
  document.getElementById("bnsOut").textContent = JSON.stringify(await res.json(), null, 2);
};

window.verifyCard = async function verifyCard() {
  const res = await fetch("/api/playground/run-scenario", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ scenario: "bns-card" }),
  });
  document.getElementById("bnsOut").textContent = JSON.stringify(await res.json(), null, 2);
};

window.selectMcpTool = function selectMcpTool(name) {
  activeTool = name;
  document.getElementById("mcpArgsInput").value = JSON.stringify(
    SAMPLE_ARGS[name] ?? {},
    null,
    2
  );
};

window.runMcpTool = async function runMcpTool() {
  const out = document.getElementById("mcpOut");
  let args = {};
  try {
    args = JSON.parse(document.getElementById("mcpArgsInput").value || "{}");
  } catch (err) {
    out.textContent = `Invalid JSON: ${err.message}`;
    return;
  }
  const res = await fetch("/api/playground/mcp-call", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name: activeTool, arguments: args }),
  });
  out.textContent = JSON.stringify(await res.json(), null, 2);
  await refreshState();
};

refreshState();
