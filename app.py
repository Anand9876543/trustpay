"""
TrustPay Web Application & REST API
Built with Python & Flask.
Coordinates Agentic AI Investigation, ML Risk Scoring, SQLite Off-chain Storage,
and Blockchain-based Incident Verification.
Course: 24CSE57 Societal Based Mini Project
Authors: Anand (1NH24CS019) & Anirudh Makam (1NH24CS021)
Guide: Dr. Soja Rani S, Dept of CSE, NHCE
"""

import os
import io
import json
from flask import Flask, request, jsonify, render_template, send_from_directory, send_file, Response

# Load local .env file if present (without requiring python-dotenv)
_env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
if os.path.exists(_env_path):
    with open(_env_path, "r", encoding="utf-8") as _ef:
        for _line in _ef:
            _line = _line.strip()
            if _line and not _line.startswith("#") and "=" in _line:
                _k, _v = _line.split("=", 1)
                os.environ.setdefault(_k.strip(), _v.strip().strip('"').strip("'"))

from core.db import (
    init_db, get_case, get_all_cases, recalculate_case_hash,
    simulate_tamper_case, update_case_blockchain_anchor
)
from core.agent import get_agent
from core.blockchain import get_blockchain_client
from core.scanner import get_scanner
from core.network_analysis import get_network_analyzer
from core.dossier import generate_case_dossier_pdf
from core.assistant import chat_assistant
from ml.risk_model import get_risk_model

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")
EVAL_RESULTS_PATH = os.path.join(BASE_DIR, "ml", "evaluation_results.json")

app = Flask(
    __name__,
    template_folder=TEMPLATES_DIR,
    static_folder=STATIC_DIR,
    static_url_path="/static"
)

# Initialize components
init_db()
agent = get_agent()
blockchain = get_blockchain_client()
risk_model = get_risk_model()
scanner = get_scanner()
network_analyzer = get_network_analyzer()


# -------------------------------------------------------------
# Frontend Routes
# -------------------------------------------------------------
@app.route("/")
def index():
    """Serves the User Investigation Web Interface"""
    return render_template("index.html")


@app.route("/dashboard")
def analyst_dashboard():
    """Serves the Analyst Audit & Blockchain Verification Dashboard"""
    return render_template("dashboard.html")


# -------------------------------------------------------------
# REST API Endpoints
# -------------------------------------------------------------
@app.route("/api/investigate", methods=["POST"])
def start_investigation_api():
    """
    Step 1: Analyzes user message, triggers rules and entity lookup,
    returns context-specific follow-up questions.
    """
    data = request.get_json() or {}
    user_message = data.get("message", "").strip()

    if not user_message:
        return jsonify({"error": "Message content cannot be empty"}), 400

    result = agent.start_investigation(user_message)
    return jsonify(result)


@app.route("/api/complete_investigation", methods=["POST"])
def complete_investigation_api():
    """
    Step 2: Synthesizes user answers, runs ML risk model,
    produces explainable report and SHA-256 hash.
    """
    data = request.get_json() or {}
    case_id = data.get("case_id")
    user_message = data.get("user_message", "")
    answers = data.get("answers", {})
    features = data.get("features", {})

    if not case_id:
        return jsonify({"error": "Case ID is required"}), 400

    result = agent.complete_investigation(case_id, user_message, answers, features)
    return jsonify(result)


@app.route("/api/anchor_to_blockchain", methods=["POST"])
def anchor_to_blockchain_api():
    """
    Step 3: Anchors the SHA-256 report hash on the blockchain ledger (Hardhat / Web3.py).
    Full transaction and message data remains securely off-chain in SQLite.
    """
    data = request.get_json() or {}
    case_id = data.get("case_id")

    if not case_id:
        return jsonify({"error": "Case ID is required"}), 400

    case = get_case(case_id)
    if not case:
        return jsonify({"error": f"Case '{case_id}' not found in off-chain database"}), 404

    report_hash = case["report_hash"]
    risk_category = case["risk_category"]
    risk_score = case["risk_score"]

    # Commit to Blockchain Ledger
    receipt = blockchain.record_incident_on_chain(
        case_id=case_id,
        report_hash=report_hash,
        risk_category=risk_category,
        risk_score=risk_score
    )

    if receipt.get("status") == "SUCCESS":
        update_case_blockchain_anchor(
            case_id=case_id,
            tx_hash=receipt["tx_hash"],
            block_number=receipt["block_number"]
        )

    return jsonify(receipt)


@app.route("/api/cases", methods=["GET"])
def get_cases_api():
    """Retrieves all cases for the Analyst Dashboard"""
    cases = get_all_cases()
    return jsonify({"cases": cases, "total": len(cases)})


@app.route("/api/case/<case_id>", methods=["GET"])
def get_single_case_api(case_id):
    """Retrieves full details for an individual case"""
    case = get_case(case_id)
    if not case:
        return jsonify({"error": "Case not found"}), 404
    return jsonify(case)


@app.route("/api/verify_case", methods=["POST"])
def verify_case_api():
    """
    On-Chain Integrity Check:
    1. Recalculates current SHA-256 hash from local SQLite record.
    2. Queries smart contract on blockchain for the anchored hash.
    3. Compares hashes: Returns VERIFIED (match) or TAMPERED (mismatch).
    """
    data = request.get_json() or {}
    case_id = data.get("case_id")

    if not case_id:
        return jsonify({"error": "Case ID is required"}), 400

    # 1. Recalculate local hash from current DB contents
    recalc_info = recalculate_case_hash(case_id)
    if not recalc_info:
        return jsonify({"error": f"Case '{case_id}' not found"}), 404

    recalculated_hash = recalc_info["recalculated_hash"]

    # 2. Query Blockchain
    verify_result = blockchain.verify_incident_on_chain(case_id, recalculated_hash)

    # 3. Assemble verification report
    response = {
        "case_id": case_id,
        "is_valid": verify_result.get("is_valid", False),
        "status": verify_result.get("status"),
        "mode": verify_result.get("mode"),
        "recalculated_local_hash": recalculated_hash,
        "stored_on_chain_hash": verify_result.get("stored_on_chain_hash"),
        "original_case_hash": recalc_info["original_stored_hash"],
        "anchored_timestamp": verify_result.get("anchored_timestamp"),
        "is_locally_altered": recalc_info["is_locally_altered"],
        "match_explanation": (
            "PASS: The recalculated SHA-256 hash of this report exactly matches the immutable hash anchored on the blockchain ledger."
            if verify_result.get("is_valid")
            else "CRITICAL ALERT: HASH MISMATCH DETECTED! The current record in the local database has been modified or tampered with after being anchored on-chain."
        )
    }

    return jsonify(response)


@app.route("/api/tamper_case", methods=["POST"])
def tamper_case_api():
    """
    Presentation Demo Utility:
    Simulates malicious tampering of a record in SQLite.
    When verified afterwards, the verification status will trigger a RED TAMPERED alert!
    """
    data = request.get_json() or {}
    case_id = data.get("case_id")
    if not case_id:
        return jsonify({"error": "Case ID is required"}), 400

    result = simulate_tamper_case(case_id)
    return jsonify(result)


@app.route("/api/metrics", methods=["GET"])
def get_metrics_api():
    """Returns evaluation metrics (Accuracy, F1, Confusion Matrix, Feature Importance)"""
    if os.path.exists(EVAL_RESULTS_PATH):
        try:
            with open(EVAL_RESULTS_PATH, "r") as f:
                data = json.load(f)
                return jsonify(data)
        except Exception as e:
            return jsonify({"error": str(e)}), 500

    return jsonify({"error": "Evaluation metrics not yet generated. Run evaluate_model.py first."}), 404


@app.route("/verify/<case_id>")
def public_verify_page(case_id):
    """
    Public On-Chain Verification endpoint.
    Opened when scanning the QR code on the 1930 Cyber-Cell Forensic Dossier.
    Directly runs on-chain cryptographic audit and displays live integrity status.
    """
    case = get_case(case_id)
    if not case:
        return render_template("verify.html", case={"case_id": case_id, "risk_category": "UNKNOWN", "risk_score": 0, "created_at": "", "extracted_amount": 0.0, "user_message": "Case not found in off-chain database."}, verification={"is_valid": False, "status": "CASE_NOT_FOUND", "mode": "NONE", "recalculated_local_hash": "N/A", "stored_on_chain_hash": "N/A"})

    recalc_info = recalculate_case_hash(case_id)
    recalculated_hash = recalc_info["recalculated_hash"] if recalc_info else ""
    verify_result = blockchain.verify_incident_on_chain(case_id, recalculated_hash)

    verification = {
        "is_valid": verify_result.get("is_valid", False),
        "status": verify_result.get("status"),
        "mode": verify_result.get("mode"),
        "recalculated_local_hash": recalculated_hash,
        "stored_on_chain_hash": verify_result.get("stored_on_chain_hash")
    }

    return render_template("verify.html", case=case, verification=verification)


@app.route("/api/scan_image", methods=["POST"])
def scan_image_api():
    """
    Multimodal Scam Scanner:
    Accepts uploaded payment screenshot / QR code (.png, .jpg, .jpeg, .webp).
    Decodes QR payload (flagging Reverse QR debit traps) and extracts text via OCR.
    """
    if "image" not in request.files:
        return jsonify({"error": "No image file provided in multipart upload"}), 400

    file = request.files["image"]
    if file.filename == "":
        return jsonify({"error": "Empty filename provided"}), 400

    try:
        scan_result = scanner.scan_image(file)
        return jsonify(scan_result)
    except Exception as e:
        return jsonify({"error": f"Image processing failed: {str(e)}"}), 500


@app.route("/api/mule-network", methods=["GET"])
def get_mule_network_api():
    """
    Cross-Case Mule Ring Network Analysis:
    Builds a NetworkX entity graph of cases, mule VPAs, and device fingerprints.
    Returns nodes, edges, and detected coordinated fraud clusters.
    """
    try:
        network_data = network_analyzer.build_network_graph()
        return jsonify(network_data)
    except Exception as e:
        return jsonify({"error": f"Network analysis failed: {str(e)}"}), 500


@app.route("/api/case/<case_id>/dossier", methods=["GET"])
def download_dossier_api(case_id):
    """
    Generates and downloads the formal 1930 Cyber-Cell Forensic Dossier (PDF)
    with embedded on-chain verification QR code.
    """
    case = get_case(case_id)
    if not case:
        return jsonify({"error": f"Case '{case_id}' not found"}), 404

    host_url = request.host_url.rstrip("/")
    try:
        pdf_bytes = generate_case_dossier_pdf(case_id, host_url=host_url)
        if not pdf_bytes:
            return jsonify({"error": "Could not generate PDF"}), 500

        return send_file(
            io.BytesIO(pdf_bytes),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"TrustPay_CyberCell_Dossier_{case_id}.pdf"
        )
    except Exception as e:
        return jsonify({"error": f"PDF generation error: {str(e)}"}), 500


@app.route("/api/generate_sample_qr", methods=["GET"])
def generate_sample_qr_api():
    """Helper route: returns synthetic UPI Reverse QR PNG for testing scanner"""
    vpa = request.args.get("vpa", "olx.armyofficer99@upi")
    name = request.args.get("name", "Captain Rajesh Army Buyer")
    amount = float(request.args.get("amount", 28000.0))
    note = request.args.get("note", "Advance Payment for Furniture")

    img = scanner.generate_synthetic_upi_qr(vpa, name, amount, note)
    if img is None:
        return jsonify({"error": "qrcode generator unavailable"}), 500

    img_io = io.BytesIO()
    img.save(img_io, "PNG")
    img_io.seek(0)
    return send_file(img_io, mimetype="image/png")


@app.route("/api/status", methods=["GET"])
def get_status_api():
    """System health and blockchain network status"""
    blockchain._check_connection()
    return jsonify({
        "status": "ONLINE",
        "service": "TrustPay AI & Blockchain Incident Verification Engine",
        "blockchain": {
            "is_connected_to_hardhat": blockchain.is_live,
            "rpc_url": blockchain.w3.provider.endpoint_uri if hasattr(blockchain.w3.provider, 'endpoint_uri') else "http://127.0.0.1:8545",
            "contract_address": blockchain.contract_address,
            "mode": "HARDHAT_ETHEREUM_LIVE" if blockchain.is_live else "CRYPTOGRAPHIC_EMULATOR"
        }
    })


@app.route("/api/chat", methods=["POST"])
def chat_api():
    """
    Interactive Gemini Cyber-Safety AI Assistant:
    Answers real-time questions about digital payment fraud, 1930 procedures,
    reverse QR scams, APK malware, and on-chain cryptographic audit guarantees.
    """
    data = request.get_json() or {}
    message = data.get("message", "").strip()
    history = data.get("history", [])
    if not message:
        return jsonify({"reply": "Please ask a question regarding payment safety, UPI fraud, or incident verification."})

    reply = chat_assistant(message, history=history)
    return jsonify({"reply": reply})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"\n=======================================================")
    print(f" TrustPay Payment Risk Investigation Server Running")
    print(f" User Interface     : http://127.0.0.1:{port}/")
    print(f" Analyst Dashboard  : http://127.0.0.1:{port}/dashboard")
    print(f"=======================================================\n")
    app.run(host="0.0.0.0", port=port, debug=False)
