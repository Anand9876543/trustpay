# TrustPay: Agentic AI + Blockchain Payment Risk Investigation

**Course:** 24CSE57 Societal Based Mini Project  
**Institution:** New Horizon College of Engineering  
**Students:** Anand (1NH24CS019) & Anirudh Makam (1NH24CS021)  
**Guide:** Dr. Soja Rani S  
**Live Deployment (Vercel):** [https://trustpay-tan.vercel.app/](https://trustpay-tan.vercel.app/) | [Analyst Dashboard](https://trustpay-tan.vercel.app/dashboard)

---

## 🏗️ Architecture Overview

```
User Portal (index.html)
      │
      ▼
Flask API (app.py)
  ├── TrustPayAgent  ─►  Rules Engine + History Lookup + Random Forest ML
  ├── Multimodal Scanner (OpenCV QR + Tesseract OCR)
  ├── XAI Explainer (SHAP / fallback feature deviation)
  ├── Network Analyzer (NetworkX mule ring detection)
  ├── Dossier Generator (fpdf2 PDF + embedded QR)
  ├── Blockchain Ledger (Web3.py → Hardhat OR Cryptographic Fallback)
  └── Gemini AI Chat Assistant (/api/chat)
      │
      ▼
Analyst Dashboard (dashboard.html)
  ├── Incident Case Ledger (SQLite)
  ├── On-Chain Integrity Verification (SHA-256 tamper detection)
  ├── Mule Ring Network Graph (vis-network + NetworkX)
  └── ML Model Metrics (RF vs LR vs Isolation Forest)
```

---

## 🚀 Quick Start (Windows — 3 Terminals)

### Prerequisites
```
Node.js >= 18, Python >= 3.10, pip
```

### Step 1 — Install Dependencies

**Python:**
```
pip install flask scikit-learn pandas web3 fpdf2 qrcode[pil] opencv-python-headless
pip install shap networkx pytesseract Pillow pyzbar requests
```

**Node.js (from project root):**
```
npm install
```

### Step 2 — Start Hardhat Local Blockchain (Terminal 1)

> ⚠️ **Windows Fix:** Use the local binary directly — `npx hardhat` from a global PATH does **not** work on Windows. Use the scripts below instead.

```bat
# Double-click this, or run in Terminal 1:
start_hardhat.bat
```

This starts a local Ethereum testnet at `http://127.0.0.1:8545`.  
Leave this terminal **open** while using TrustPay.

**Alternatively, from PowerShell/CMD:**
```
.\node_modules\.bin\hardhat.cmd node
```

### Step 3 — Deploy the Smart Contract (Terminal 2, while Hardhat is running)

```bat
deploy_contract.bat
```

Or manually:
```
.\node_modules\.bin\hardhat.cmd run scripts/deploy.js --network localhost
```

This writes the contract address + ABI to `core/contract_info.json`.

### Step 4 — Start the Flask Server (Terminal 2 or 3)

```bat
start_server.bat
```

Or manually:
```
python app.py
```

### Step 5 — Open in Browser

| URL | Description |
|-----|-------------|
| `http://127.0.0.1:5000/` | User Investigation Portal |
| `http://127.0.0.1:5000/dashboard` | Analyst Audit Dashboard |
| `http://127.0.0.1:5000/verify/<case_id>` | Public On-Chain Verification |

---

## 🔧 Blockchain Fallback Mode

If Hardhat is **not running**, the app automatically activates the **Cryptographic Fallback Ledger** — a SHA-256 based local emulator that provides identical tamper-detection guarantees without requiring a live Ethereum node. All features work in fallback mode.

---

## 📂 Project Structure

```
trustpay/
├── app.py                    # Flask application + all API routes
├── core/
│   ├── agent.py              # TrustPayAgent: AI orchestration + follow-up Q&A
│   ├── rules_engine.py       # Pattern-matching heuristics for scam detection
│   ├── db.py                 # SQLite off-chain storage + SHA-256 canonical hashing
│   ├── blockchain.py         # Web3.py ↔ Hardhat OR Cryptographic Fallback Ledger
│   ├── scanner.py            # QR Code decoder (OpenCV/pyzbar) + OCR (Tesseract)
│   ├── network_analysis.py   # NetworkX mule ring / fraud cluster detection
│   ├── dossier.py            # fpdf2 PDF forensic dossier generator
│   ├── assistant.py          # Gemini / expert AI cyber-safety chat assistant
│   ├── history_lookup.py     # Mock VPA / beneficiary reputation lookup
│   └── trustpay.db           # SQLite database (auto-created)
├── ml/
│   └── risk_model.py         # Random Forest classifier + SHAP XAI explainer
├── contracts/
│   └── TrustPayLedger.sol    # Solidity smart contract (Hardhat)
├── scripts/
│   └── deploy.js             # Hardhat deploy script → writes core/contract_info.json
├── templates/
│   ├── index.html            # User Investigation Portal
│   ├── dashboard.html        # Analyst Audit Dashboard
│   └── verify.html           # Public On-Chain Verification page
├── static/
│   ├── css/style.css         # Cyber-fintech dark theme + glassmorphism
│   └── js/
│       ├── app.js            # User portal JS (investigation, QR scan, anchoring)
│       ├── dashboard.js      # Analyst dashboard JS (KPIs, audit, network, XAI)
│       └── chat.js           # Gemini Chat Drawer JS (toggle, send, render)
├── hardhat.config.js         # Hardhat network configuration
├── package.json              # Node.js dependencies
├── requirements.txt          # Python dependencies
├── start_hardhat.bat         # ✅ Windows: Start Hardhat local node
├── deploy_contract.bat       # ✅ Windows: Deploy smart contract
├── start_server.bat          # ✅ Windows: Start Flask server
└── run_e2e_tests.py          # ✅ Full end-to-end automated test suite
```

---

## ✅ Feature Summary

| Feature | Technology | Status |
|---------|-----------|--------|
| Agentic AI Investigation | Rule Engine + ML + Follow-up Q&A | ✅ |
| Random Forest Risk Scoring | scikit-learn (8 features) | ✅ |
| XAI Risk Explanation | SHAP TreeExplainer + fallback | ✅ |
| Blockchain Hash Anchoring | Hardhat (Solidity) + Web3.py | ✅ |
| Cryptographic Fallback Ledger | SHA-256 local emulator | ✅ |
| Tamper Detection Demo | SQLite modification + hash mismatch | ✅ |
| Multimodal QR Decoder | OpenCV + pyzbar + UPI metadata parser | ✅ |
| Screenshot OCR | pytesseract (Tesseract) + fallback | ✅ |
| Mule Ring Network Graph | NetworkX + vis-network | ✅ |
| 1930 Cyber-Cell PDF Dossier | fpdf2 + qrcode + Unicode sanitizer | ✅ |
| Public Verification Page | /verify/<case_id> (QR scannable) | ✅ |
| Gemini AI Chat Assistant | Google Gemini API + expert fallback | ✅ |
| Analyst Dashboard | KPIs, case ledger, XAI charts | ✅ |
| Responsive UI | Dark cyber-fintech theme + glassmorphism | ✅ |

---

## 🩺 Running Tests

```
python run_e2e_tests.py
```

Expected output: **84/84 tests passed**

---

## ⛓️ Hardhat Notes

| Command | Windows (correct) | ❌ Incorrect on Windows |
|---------|-------------------|------------------------|
| Start node | `.\node_modules\.bin\hardhat.cmd node` | `npx hardhat node` |
| Compile | `.\node_modules\.bin\hardhat.cmd compile` | `npx.cmd hardhat compile` |
| Deploy | `.\node_modules\.bin\hardhat.cmd run scripts/deploy.js --network localhost` | — |

> **Why?** On Windows, `npx hardhat` tries to find a global Hardhat installation and fails with `HHE22`. Always use the local `.\node_modules\.bin\hardhat.cmd` binary.
