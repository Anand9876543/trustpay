/**
 * TrustPay Analyst Dashboard Logic
 * Handles case loading, KPI calculations, on-chain zero-trust verification,
 * live SQLite tampering demo, and ML metrics visualization.
 */

let allCases = [];

document.addEventListener("DOMContentLoaded", () => {
  refreshDashboard();
  loadMetrics();
});

function switchTab(tabId, btn) {
  document.querySelectorAll(".tab-content").forEach(el => el.classList.add("hidden"));
  document.querySelectorAll(".tab-btn").forEach(el => el.classList.remove("active"));

  document.getElementById(tabId).classList.remove("hidden");
  btn.classList.add("active");

  if (tabId === "networkTab") {
    loadMuleNetwork();
  }
}

async function refreshDashboard() {
  try {
    const res = await fetch("/api/cases");
    const data = await res.json();
    allCases = data.cases || [];

    updateKPIs();
    renderCasesTable();
    populateAuditSelect();
  } catch (err) {
    console.error("Failed to load cases:", err);
  }
}

function updateKPIs() {
  const total = allCases.length;
  const highCritical = allCases.filter(c => ["HIGH", "CRITICAL"].includes(c.risk_category)).length;
  const anchored = allCases.filter(c => c.blockchain_status === "ANCHORED").length;
  const avgScore = total > 0 ? (allCases.reduce((acc, c) => acc + (c.risk_score || 0), 0) / total).toFixed(1) : 0;

  document.getElementById("kpiTotal").innerText = total;
  document.getElementById("kpiHighCritical").innerText = highCritical;
  document.getElementById("kpiAnchored").innerText = anchored;
  document.getElementById("kpiAvgScore").innerText = `${avgScore} / 100`;
}

function renderCasesTable() {
  const tbody = document.getElementById("casesTableBody");
  tbody.innerHTML = "";

  if (allCases.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: var(--text-muted); padding: 24px;">No cases recorded yet. Run an investigation from the user interface first.</td></tr>`;
    return;
  }

  allCases.forEach(c => {
    const tr = document.createElement("tr");

    const categoryClass = c.risk_category.toLowerCase().includes("crit") ? "critical" :
                          c.risk_category.toLowerCase().includes("high") ? "high" :
                          c.risk_category.toLowerCase().includes("med") ? "medium" : "low";

    const statusClass = c.blockchain_status === "ANCHORED" ? "verified" : "pending";

    tr.innerHTML = `
      <td><strong>${c.case_id}</strong></td>
      <td><span class="risk-badge ${categoryClass}" style="font-size: 0.75rem; padding: 3px 8px;">${c.risk_category}</span></td>
      <td><strong>${c.risk_score}</strong></td>
      <td>₹${Number(c.extracted_amount || 0).toLocaleString()}</td>
      <td style="color: #374151; font-weight: 500;">${c.beneficiary_vpa || "N/A"}</td>
      <td><span class="status-badge ${statusClass}">${c.blockchain_status}</span></td>
      <td><span class="hash-pill" style="font-size: 0.75rem;">${(c.report_hash || "").substring(0, 16)}...</span></td>
      <td>
        <button onclick="inspectCase('${c.case_id}')" class="btn-secondary" style="padding: 4px 10px; font-size: 0.8rem;">
          <i class="fa-solid fa-magnifying-glass"></i> Audit
        </button>
      </td>
    `;
    tbody.appendChild(tr);
  });
}

function filterCasesTable() {
  const query = document.getElementById("filterInput").value.toLowerCase();
  const rows = document.querySelectorAll("#casesTableBody tr");

  rows.forEach(r => {
    const text = r.innerText.toLowerCase();
    r.style.display = text.includes(query) ? "" : "none";
  });
}

function populateAuditSelect() {
  const select = document.getElementById("auditCaseSelect");
  select.innerHTML = "";

  if (allCases.length === 0) {
    select.innerHTML = `<option value="">No cases available</option>`;
    return;
  }

  allCases.forEach(c => {
    const opt = document.createElement("option");
    opt.value = c.case_id;
    opt.innerText = `${c.case_id} - [${c.risk_category}] Score: ${c.risk_score}`;
    select.appendChild(opt);
  });

  loadCaseForAudit();
}

function inspectCase(caseId) {
  // Switch to audit tab and select case
  const auditBtn = document.querySelectorAll(".tab-btn")[1];
  switchTab("auditTab", auditBtn);

  const select = document.getElementById("auditCaseSelect");
  select.value = caseId;
  loadCaseForAudit();
}

function loadCaseForAudit() {
  const caseId = document.getElementById("auditCaseSelect").value;
  const caseData = allCases.find(c => c.case_id === caseId);

  const titleEl = document.getElementById("auditCaseTitle");
  const metaEl = document.getElementById("auditCaseMeta");
  const resultBox = document.getElementById("verificationResultBox");
  const xaiSection = document.getElementById("xaiBreakdownSection");
  const xaiContainer = document.getElementById("xaiBarsContainer");
  const actionsRow = document.getElementById("auditActionsRow");
  const publicVerifyLink = document.getElementById("btnPublicVerifyLinkModal");

  resultBox.classList.add("hidden");

  if (!caseData) {
    titleEl.innerText = "No case selected";
    metaEl.innerHTML = "";
    xaiSection.classList.add("hidden");
    actionsRow.classList.add("hidden");
    return;
  }

  titleEl.innerHTML = `Case: <span style="color: #dc2626;">${caseData.case_id}</span> (${caseData.risk_category} RISK - ${caseData.risk_score}/100)`;
  metaEl.innerHTML = `
    <div style="margin-bottom: 8px;"><strong>Submitted Message:</strong> <em>"${caseData.user_message}"</em></div>
    <div style="margin-bottom: 8px;"><strong>Beneficiary:</strong> ${caseData.beneficiary_vpa || "N/A"} | <strong>Amount:</strong> ₹${Number(caseData.extracted_amount || 0).toLocaleString()}</div>
    <div style="margin-bottom: 8px;"><strong>Original Off-Chain Hash:</strong> <span class="hash-pill" style="font-size: 0.8rem;">${caseData.report_hash}</span></div>
    <div style="margin-bottom: 8px;"><strong>Blockchain Tx:</strong> <span class="hash-pill" style="font-size: 0.8rem;">${caseData.blockchain_tx_hash || "Not anchored yet"}</span></div>
    <div><strong>AI Findings:</strong> ${caseData.explanation}</div>
  `;

  // Render Explainable AI (XAI) Breakdown Bars
  const xaiList = caseData.xai_breakdown || [];
  if (xaiList.length > 0) {
    xaiSection.classList.remove("hidden");
    xaiContainer.innerHTML = "";

    xaiList.forEach(item => {
      const isRiskIncrease = item.direction === "increases_risk";
      const impactVal = Math.abs(item.impact || 0);
      const barWidth = Math.min(100, Math.max(12, Math.round(impactVal * 250)));
      const barColor = isRiskIncrease ? "linear-gradient(90deg, #f97316, #ef4444)" : "linear-gradient(90deg, #10b981, #059669)";
      const badgeColor = isRiskIncrease ? "#dc2626" : "#15803d";
      const sign = (item.impact >= 0) ? "+" : "";

      const div = document.createElement("div");
      div.style.marginBottom = "10px";
      div.innerHTML = `
        <div style="display: flex; justify-content: space-between; font-size: 0.82rem; margin-bottom: 3px;">
          <span><strong>${item.display_name || item.feature}</strong> <span style="color: #4b5563;">(value: ${Number(item.feature_value).toLocaleString()})</span></span>
          <span style="font-weight: 700; color: ${badgeColor}; font-family: monospace;">${sign}${item.impact} (${isRiskIncrease ? 'Increases Risk' : 'Reduces Risk'})</span>
        </div>
        <div style="background: #e5e7eb; height: 8px; border-radius: 4px; overflow: hidden; border: 1px solid #d1d5db;">
          <div style="background: ${barColor}; height: 100%; width: ${barWidth}%; border-radius: 4px; transition: width 0.5s ease;"></div>
        </div>
      `;
      xaiContainer.appendChild(div);
    });
  } else {
    xaiSection.classList.add("hidden");
  }

  // Setup Dossier & Public Verification links
  actionsRow.classList.remove("hidden");
  if (publicVerifyLink) {
    publicVerifyLink.href = `/verify/${caseData.case_id}`;
  }
}

function downloadDossierForSelectedCase() {
  const caseId = document.getElementById("auditCaseSelect").value;
  if (!caseId) {
    alert("Please select a case first.");
    return;
  }
  window.location.href = `/api/case/${caseId}/dossier`;
}

// -------------------------------------------------------------
// Cross-Case Mule Ring Network Graph (Vis-Network Integration)
// -------------------------------------------------------------
let networkInstance = null;

async function loadMuleNetwork() {
  const container = document.getElementById("networkGraphContainer");
  const clustersList = document.getElementById("muleClustersList");

  try {
    const res = await fetch("/api/mule-network");
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Failed to load network");

    // Update Stats
    document.getElementById("netStatCases").innerText = data.stats.total_cases;
    document.getElementById("netStatVpas").innerText = data.stats.unique_vpas;
    document.getElementById("netStatRings").innerText = data.stats.mule_rings_detected;
    document.getElementById("netStatAmount").innerText = `₹${Number(data.stats.total_flagged_amount).toLocaleString()}`;

    // Render Clusters
    clustersList.innerHTML = "";
    if (data.clusters.length === 0) {
      clustersList.innerHTML = `<div style="color: #4b5563; font-size: 0.85rem; padding: 12px;">No coordinated mule rings detected across existing transactions.</div>`;
    } else {
      data.clusters.forEach(cl => {
        const div = document.createElement("div");
        div.style.background = "var(--bg-card)";
        div.style.border = `1px solid ${cl.risk_severity === 'CRITICAL' ? '#dc2626' : '#ea580c'}`;
        div.style.borderRadius = "8px";
        div.style.padding = "14px";
        div.innerHTML = `
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
            <strong style="color: #111827;">${cl.cluster_id}: ${cl.entity_type}</strong>
            <span class="risk-badge ${cl.risk_severity.toLowerCase()}" style="font-size: 0.7rem; padding: 2px 8px;">${cl.risk_severity}</span>
          </div>
          <div style="font-size: 0.85rem; color: #b91c1c; font-family: monospace; font-weight: 600; margin-bottom: 6px;">${cl.primary_entity}</div>
          <div style="font-size: 0.8rem; color: #374151; margin-bottom: 6px;">
            Linked to <strong>${cl.case_count} distinct incident(s)</strong> | Total: <strong>₹${Number(cl.total_attempted_fraud).toLocaleString()}</strong>
          </div>
          <div style="font-size: 0.75rem; color: #4b5563;">
            Cases: ${cl.linked_case_ids.map(cid => `<span class="hash-pill" style="font-size: 0.7rem; cursor:pointer;" onclick="inspectCase('${cid}')">${cid}</span>`).join(' ')}
          </div>
        `;
        clustersList.appendChild(div);
      });
    }

    // Render Interactive Vis-Network Graph
    if (typeof vis !== "undefined") {
      const visNodes = new vis.DataSet(data.nodes.map(n => ({
        ...n,
        font: { color: "#111827", size: 12, face: "sans-serif", strokeWidth: 3, strokeColor: "#ffffff" },
        borderWidth: 2,
        shadow: true
      })));

      const visEdges = new vis.DataSet(data.edges.map(e => ({
        ...e,
        font: { color: "#374151", size: 10, align: "middle", background: "#ffffff" },
        smooth: { type: "continuous" }
      })));

      const graphData = { nodes: visNodes, edges: visEdges };
      const options = {
        nodes: {
          shape: "box",
          margin: 10
        },
        edges: {
          color: { color: "#6b7280", highlight: "#dc2626" },
          arrows: { to: { enabled: true, scaleFactor: 0.6 } }
        },
        physics: {
          stabilization: true,
          barnesHut: {
            gravitationalConstant: -2000,
            springConstant: 0.04,
            springLength: 95
          }
        },
        interaction: {
          hover: true,
          tooltipDelay: 100,
          zoomView: true
        }
      };

      if (networkInstance) {
        networkInstance.destroy();
      }
      container.innerHTML = "";
      networkInstance = new vis.Network(container, graphData, options);

      networkInstance.on("selectNode", function (params) {
        if (params.nodes.length > 0) {
          const selectedNodeId = params.nodes[0];
          if (selectedNodeId.startsWith("CASE-")) {
            inspectCase(selectedNodeId);
          }
        }
      });
    } else {
      // Graceful fallback if CDN is not reachable
      container.innerHTML = `
        <div style="padding: 24px; color: #374151; text-align: center;">
          <i class="fa-solid fa-circle-nodes" style="font-size: 2rem; color: #dc2626; margin-bottom: 8px;"></i>
          <h4>Network Graph Entities Loaded</h4>
          <p style="font-size: 0.85rem; color: #4b5563;">${data.nodes.length} entity nodes and ${data.edges.length} cross-case edges mapped.</p>
        </div>
      `;
    }
  } catch (err) {
    container.innerHTML = `<div style="color: #dc2626; padding: 20px;">Graph failed to load: ${err.message}</div>`;
  }
}

async function verifyCaseIntegrity() {
  const caseId = document.getElementById("auditCaseSelect").value;
  if (!caseId) return;

  const btn = document.getElementById("btnVerifyIntegrity");
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span> Querying Blockchain Ledger...`;

  try {
    const res = await fetch("/api/verify_case", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ case_id: caseId })
    });

    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Verification failed");

    renderVerificationResult(data);
  } catch (err) {
    alert("Verification Error: " + err.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = `<i class="fa-solid fa-shield-halved"></i> <span>Verify Integrity on Blockchain</span>`;
  }
}

function renderVerificationResult(data) {
  const box = document.getElementById("verificationResultBox");
  box.classList.remove("hidden");

  const isValid = data.is_valid;
  box.className = `audit-box ${isValid ? "verified" : "tampered"}`;

  box.innerHTML = `
    <div style="font-size: 2.5rem;">
      <i class="fa-solid ${isValid ? "fa-shield-check" : "fa-triangle-exclamation"}"></i>
    </div>
    <div style="flex: 1;">
      <h3 style="margin-bottom: 4px;">
        ${isValid ? "VERIFIED (Report Integrity Untouched)" : "ALERT: TAMPERED RECORD DETECTED!"}
      </h3>
      <p style="font-size: 0.85rem; margin-bottom: 8px; color: ${isValid ? '#a7f3d0' : '#fecaca'};">
        ${data.match_explanation}
      </p>
      <div style="font-size: 0.8rem; font-family: monospace;">
        <div><strong>Recalculated Local SQLite Hash:</strong> ${data.recalculated_local_hash}</div>
        <div><strong>Immutable On-Chain Hash:</strong> ${data.stored_on_chain_hash || "NOT RECORDED"}</div>
        <div><strong>Ledger Mode:</strong> ${data.mode}</div>
      </div>
    </div>
  `;
}

async function tamperSelectedCase() {
  const caseId = document.getElementById("auditCaseSelect").value;
  if (!caseId) return;

  if (!confirm(`Simulate unauthorized modification of Case ${caseId} in SQLite?\n(This will alter risk score to 10 to demonstrate blockchain tamper detection).`)) {
    return;
  }

  try {
    const res = await fetch("/api/tamper_case", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ case_id: caseId })
    });

    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Tamper simulation failed");

    alert(`Case ${caseId} in SQLite modified successfully!\nNow click 'Verify Integrity on Blockchain' to witness the live tamper detection alarm.`);
    await refreshDashboard();
    document.getElementById("auditCaseSelect").value = caseId;
    loadCaseForAudit();
  } catch (err) {
    alert("Error: " + err.message);
  }
}

async function loadMetrics() {
  try {
    const res = await fetch("/api/metrics");
    const data = await res.json();
    if (!res.ok) return;

    // Random Forest
    if (data["Random Forest"]) {
      const rf = data["Random Forest"];
      document.getElementById("rfAcc").innerText = `${(rf.accuracy * 100).toFixed(2)}%`;
      document.getElementById("rfPrec").innerText = `${(rf.precision * 100).toFixed(2)}%`;
      document.getElementById("rfRec").innerText = `${(rf.recall * 100).toFixed(2)}%`;
      document.getElementById("rfF1").innerText = `${(rf.f1_score * 100).toFixed(2)}%`;

      const cm = rf.confusion_matrix;
      document.getElementById("cmTN").innerText = cm.true_negatives;
      document.getElementById("cmFP").innerText = cm.false_positives;
      document.getElementById("cmFN").innerText = cm.false_negatives;
      document.getElementById("cmTP").innerText = cm.true_positives;
    }

    // Logistic Regression
    if (data["Logistic Regression"]) {
      const lr = data["Logistic Regression"];
      document.getElementById("lrAcc").innerText = `${(lr.accuracy * 100).toFixed(2)}%`;
      document.getElementById("lrPrec").innerText = `${(lr.precision * 100).toFixed(2)}%`;
      document.getElementById("lrRec").innerText = `${(lr.recall * 100).toFixed(2)}%`;
      document.getElementById("lrF1").innerText = `${(lr.f1_score * 100).toFixed(2)}%`;
    }

    // Isolation Forest
    if (data["Isolation Forest"]) {
      const iso = data["Isolation Forest"];
      document.getElementById("isoAcc").innerText = `${(iso.accuracy * 100).toFixed(2)}%`;
      document.getElementById("isoPrec").innerText = `${(iso.precision * 100).toFixed(2)}%`;
      document.getElementById("isoRec").innerText = `${(iso.recall * 100).toFixed(2)}%`;
      document.getElementById("isoF1").innerText = `${(iso.f1_score * 100).toFixed(2)}%`;
    }

    // Feature Importances
    if (data["feature_importances"]) {
      const fiList = document.getElementById("featureImportanceList");
      fiList.innerHTML = "";
      const sorted = Object.entries(data["feature_importances"]).sort((a, b) => b[1] - a[1]);
      sorted.forEach(([feat, score]) => {
        const div = document.createElement("div");
        div.style.marginBottom = "8px";
        const pct = (score * 100).toFixed(1);
        div.innerHTML = `
          <div style="display: flex; justify-content: space-between; margin-bottom: 2px;">
            <span>${feat}</span>
            <strong>${pct}%</strong>
          </div>
          <div style="background: #1f2937; height: 6px; border-radius: 3px; overflow: hidden;">
            <div style="background: #dc2626; height: 100%; width: ${pct}%;"></div>
          </div>
        `;
        fiList.appendChild(div);
      });
    }
  } catch (err) {
    console.warn("Metrics unavailable:", err);
  }
}
