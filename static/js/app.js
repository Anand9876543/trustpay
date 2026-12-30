/**
 * TrustPay User Investigation Frontend Logic
 * Coordinates multi-turn AI agent interaction, question responses,
 * report rendering, and blockchain anchoring.
 */

let currentCaseId = null;
let currentFeatures = {};
let currentMessage = "";

const SCENARIOS = {
  upi_pin: "Your BESCOM electricity connection will be disconnected tonight at 9:30 PM due to unpaid bill of Rs 4,500. Click http://bescom-bill.apk or approve the UPI collect request and enter your UPI PIN to claim a 50% discount refund on your bill.",
  olx_qr: "Hello, I am Captain Rajesh from Indian Army. I want to buy your wooden dining table listed on OLX. I am currently posted in border camp. I am sending you a QR code of Rs. 28,000. Please scan this QR code immediately using PhonePe to receive the advance payment in your bank.",
  remote_app: "Dear Customer, your SBI account and debit card are suspended due to pending KYC update. To reactivate within 15 minutes, download AnyDesk from support link, grant screen permissions, and send Rs 10 verification charge to sbi.kyc.update@paytm.",
  legitimate: "Electricity bill payment of Rs. 1,240 for BESCOM Consumer Account #4819201 paid to verified utility handle electricity.bescom@karnataka via NetBanking."
};

function loadScenario(type) {
  if (SCENARIOS[type]) {
    document.getElementById("messageInput").value = SCENARIOS[type];
  }
}

async function startInvestigation() {
  const messageInput = document.getElementById("messageInput");
  const text = messageInput.value.trim();

  if (!text) {
    alert("Please enter or paste a suspicious payment message first.");
    return;
  }

  currentMessage = text;
  const btn = document.getElementById("btnInvestigate");
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span> Analyzing with Agent...`;

  try {
    const res = await fetch("/api/investigate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: text })
    });

    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Investigation failed");

    currentCaseId = data.case_id;
    currentFeatures = data.features;

    // Render questions if AI formulated them
    if (data.follow_up_questions && data.follow_up_questions.length > 0) {
      renderQuestions(data.follow_up_questions);
      document.getElementById("inputCard").classList.add("hidden");
      document.getElementById("questionCard").classList.remove("hidden");
    } else {
      // Direct jump to completion
      await submitAnswers({});
    }
  } catch (err) {
    alert("Error: " + err.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = `<span>Investigate with AI Agent</span> <i class="fa-solid fa-arrow-right"></i>`;
  }
}

function renderQuestions(questions) {
  const container = document.getElementById("questionsContainer");
  container.innerHTML = "";

  questions.forEach((q, idx) => {
    const item = document.createElement("div");
    item.className = "question-item";

    let optionsHtml = "";
    q.options.forEach((opt, optIdx) => {
      const isChecked = (opt === q.recommended || optIdx === 0) ? "checked" : "";
      optionsHtml += `
        <label class="option-label">
          <input type="radio" name="${q.id}" value="${opt}" ${isChecked}>
          <span>${opt}</span>
        </label>
      `;
    });

    item.innerHTML = `
      <div class="question-text">
        <span style="color: #dc2626; font-weight: 700;">Q${idx + 1}:</span> ${q.question}
      </div>
      <div class="options-group">
        ${optionsHtml}
      </div>
    `;
    container.appendChild(item);
  });
}

async function submitAnswers() {
  const answers = {};
  const radioInputs = document.querySelectorAll('#questionsContainer input[type="radio"]:checked');
  radioInputs.forEach(r => {
    answers[r.name] = r.value;
  });

  const btn = document.getElementById("btnSubmitAnswers");
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner"></span> Synthesizing Report...`;
  }

  try {
    const res = await fetch("/api/complete_investigation", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        case_id: currentCaseId,
        user_message: currentMessage,
        answers: answers,
        features: currentFeatures
      })
    });

    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Failed to complete investigation");

    renderVerdict(data);
  } catch (err) {
    alert("Error completing investigation: " + err.message);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = `<span>Compute Risk Assessment</span> <i class="fa-solid fa-calculator"></i>`;
    }
  }
}

function renderVerdict(data) {
  document.getElementById("inputCard").classList.add("hidden");
  document.getElementById("questionCard").classList.add("hidden");
  document.getElementById("verdictCard").classList.remove("hidden");

  document.getElementById("caseIdBadge").innerText = data.case_id;
  document.getElementById("riskScoreValue").innerText = data.risk_score;

  const badge = document.getElementById("riskCategoryBadge");
  const badgeText = document.getElementById("riskCategoryText");
  badge.className = `risk-badge ${data.risk_category.toLowerCase()}`;
  badgeText.innerText = `${data.risk_category} RISK`;

  // Render factors
  const factorsList = document.getElementById("factorsList");
  factorsList.innerHTML = "";
  (data.contributing_factors || []).forEach(f => {
    const li = document.createElement("li");
    li.className = "factor-item";
    const impactClass = (f.impact || "low").toLowerCase();
    li.innerHTML = `
      <span class="factor-tag ${impactClass}">${f.impact}</span>
      <div>
        <strong>${f.factor}:</strong>
        <span style="color: #374151; margin-left: 6px;">${f.detail}</span>
      </div>
    `;
    factorsList.appendChild(li);
  });

  // Plain-Language Findings & Recommendations
  document.getElementById("findingsText").innerText = data.explanation;
  document.getElementById("recommendationsText").innerText = data.recommendations;
}

async function anchorToBlockchain() {
  if (!currentCaseId) return;

  const btn = document.getElementById("btnAnchorBlockchain");
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span> Anchoring to Ledger...`;

  try {
    const res = await fetch("/api/anchor_to_blockchain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ case_id: currentCaseId })
    });

    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Blockchain anchoring failed");

    // Display Step 4
    document.getElementById("bcReportHash").innerText = data.report_hash;
    document.getElementById("bcTxHash").innerText = data.tx_hash;
    document.getElementById("bcBlockNum").innerText = `#${data.block_number} (${data.mode})`;
    document.getElementById("bcContractAddress").innerText = data.contract_address;

    const verifyLink = document.getElementById("btnPublicVerifyLink");
    if (verifyLink) {
      verifyLink.href = `/verify/${currentCaseId}`;
    }

    document.getElementById("blockchainCard").classList.remove("hidden");
    document.getElementById("blockchainCard").scrollIntoView({ behavior: "smooth" });

    btn.style.display = "none";
  } catch (err) {
    alert("Blockchain Error: " + err.message);
    btn.disabled = false;
    btn.innerHTML = `<i class="fa-brands fa-ethereum"></i> <span>Anchor Tamper-Proof Hash to Blockchain</span>`;
  }
}

function downloadCurrentDossier() {
  if (!currentCaseId) {
    alert("Please complete an investigation first.");
    return;
  }
  window.location.href = `/api/case/${currentCaseId}/dossier`;
}

// -------------------------------------------------------------
// Multimodal Scam Scanner: Image / QR Upload Logic
// -------------------------------------------------------------
async function handleImageSelected(file) {
  if (!file) return;

  const previewBox = document.getElementById("scanPreviewBox");
  const previewContent = document.getElementById("scanPreviewContent");
  previewBox.classList.remove("hidden");
  previewContent.innerHTML = `<span class="spinner"></span> <em>Scanning image with OpenCV QR detector & OCR engine...</em>`;

  const formData = new FormData();
  formData.append("image", file);

  try {
    const res = await fetch("/api/scan_image", {
      method: "POST",
      body: formData
    });

    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Image scan failed");

    let html = "";
    if (data.is_upi_qr) {
      const meta = data.upi_metadata || {};
      html += `
        <div style="background: #fef2f2; border: 1px solid #ef4444; border-radius: 6px; padding: 10px; margin-bottom: 8px;">
          <strong style="color: #b91c1c;"><i class="fa-solid fa-triangle-exclamation"></i> REVERSE QR DEBIT TRAP DETECTED!</strong>
          <div style="margin-top: 4px; font-size: 0.85rem; color: #111827;">
            <strong>Target Payee:</strong> ${meta.payee_name || "Unknown"} (${meta.payee_vpa || "N/A"})<br>
            <strong>Requested Debit:</strong> ₹${Number(meta.amount || 0).toLocaleString()}
          </div>
          <div style="margin-top: 6px; font-size: 0.8rem; color: #7f1d1d;">
            ${data.warning || "Scanning this code will debit your account, NOT credit funds."}
          </div>
        </div>
      `;
    } else if (data.qr_detected) {
      html += `
        <div style="margin-bottom: 6px;">
          <span class="status-badge verified">QR CODE DETECTED</span>
          <span class="hash-pill" style="font-size: 0.8rem;">${data.qr_raw_data}</span>
        </div>
      `;
    }

    if (data.ocr_extracted_text) {
      html += `
        <div style="margin-top: 6px;">
          <strong style="color: #111827;"><i class="fa-solid fa-font"></i> OCR Extracted Text:</strong>
          <div style="font-style: italic; margin-top: 2px; color: #374151; max-height: 80px; overflow-y: auto;">
            "${data.ocr_extracted_text.substring(0, 250)}..."
          </div>
        </div>
      `;
    }

    if (!data.qr_detected && !data.ocr_extracted_text) {
      html += `<div style="color: #4b5563;">No recognizable QR code or text found. Please describe the payment request manually below.</div>`;
    }

    previewContent.innerHTML = html;

    // Prepopulate message input with synthesized scan context
    if (data.combined_extracted_text) {
      const msgInput = document.getElementById("messageInput");
      msgInput.value = data.combined_extracted_text;
      msgInput.scrollIntoView({ behavior: "smooth" });
    }
  } catch (err) {
    previewContent.innerHTML = `<div style="color: #dc2626;"><i class="fa-solid fa-circle-xmark"></i> Scan failed: ${err.message}</div>`;
  }
}

function clearImageScan() {
  document.getElementById("scanPreviewBox").classList.add("hidden");
  document.getElementById("scanPreviewContent").innerHTML = "";
  document.getElementById("imageFileInput").value = "";
}

// Drag & Drop Setup
document.addEventListener("DOMContentLoaded", () => {
  const dropZone = document.getElementById("dropZone");
  if (!dropZone) return;

  ["dragenter", "dragover"].forEach(eventName => {
    dropZone.addEventListener(eventName, (e) => {
      e.preventDefault();
      dropZone.style.borderColor = "#6366f1";
      dropZone.style.background = "rgba(99, 102, 241, 0.15)";
    }, false);
  });

  ["dragleave", "drop"].forEach(eventName => {
    dropZone.addEventListener(eventName, (e) => {
      e.preventDefault();
      dropZone.style.borderColor = "rgba(99, 102, 241, 0.4)";
      dropZone.style.background = "rgba(31, 41, 55, 0.4)";
    }, false);
  });

  dropZone.addEventListener("drop", (e) => {
    const dt = e.dataTransfer;
    const files = dt.files;
    if (files && files.length > 0) {
      handleImageSelected(files[0]);
    }
  });
});

function resetForm() {
  currentCaseId = null;
  currentFeatures = {};
  currentMessage = "";

  document.getElementById("messageInput").value = "";
  document.getElementById("inputCard").classList.remove("hidden");
  document.getElementById("questionCard").classList.add("hidden");
  document.getElementById("verdictCard").classList.add("hidden");
  document.getElementById("blockchainCard").classList.add("hidden");

  const btn = document.getElementById("btnAnchorBlockchain");
  btn.style.display = "inline-flex";
  btn.disabled = false;
  btn.innerHTML = `<i class="fa-brands fa-ethereum"></i> <span>Anchor Tamper-Proof Hash to Blockchain</span>`;
}
