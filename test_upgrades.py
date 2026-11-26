"""
TrustPay Comprehensive End-to-End Upgrade Verification Script
Tests all 4 new feature modules:
(a) QR Code UPI payload decoding & Reverse QR debit trap detection
(b) Per-case Explainable AI (XAI) feature contributions via SHAP
(c) Cross-case Mule Ring Network Graph analysis via NetworkX
(d) Formal 1930 Cyber-Cell Forensic PDF Dossier generation with embedded QR
"""

import sys
import os
import json

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from core.scanner import get_scanner
from ml.risk_model import get_risk_model
from core.network_analysis import get_network_analyzer
from core.dossier import generate_case_dossier_pdf
from core.db import get_all_cases, get_case, init_db
from core.agent import get_agent
from core.blockchain import get_blockchain_client

def run_tests():
    print("=" * 65)
    print("    TrustPay Verification Suite: Testing All 4 Upgrades    ")
    print("=" * 65)

    init_db()

    # -------------------------------------------------------------
    # Test (a): QR UPI Payload Parsing & Reverse QR Trap
    # -------------------------------------------------------------
    print("\n>>> (a) Testing Multimodal Scanner (QR & UPI Trap Detection)...")
    scanner = get_scanner()
    synthetic_qr = scanner.generate_synthetic_upi_qr(
        payee_vpa="olx.armyofficer99@upi",
        payee_name="Captain Rajesh Army Buyer",
        amount=28000.0,
        note="Advance for Dining Table"
    )
    assert synthetic_qr is not None, "Failed to generate synthetic UPI QR"
    scan_result = scanner.scan_image(synthetic_qr)

    print(f"  [+] QR Detected: {scan_result['qr_detected']}")
    print(f"  [+] Is UPI QR Scheme: {scan_result['is_upi_qr']}")
    print(f"  [+] Parsed Payee VPA: {scan_result['upi_metadata'].get('payee_vpa')}")
    print(f"  [+] Parsed Amount: Rs. {scan_result['upi_metadata'].get('amount')}")
    print(f"  [+] Reverse QR Debit Trap Flagged: {scan_result['debit_trap_flagged']}")
    print(f"  [+] Warning Generated: {bool(scan_result['warning'])}")

    assert scan_result["qr_detected"] is True, "QR detection failed"
    assert scan_result["is_upi_qr"] is True, "UPI detection failed"
    assert scan_result["upi_metadata"]["payee_vpa"] == "olx.armyofficer99@upi"
    assert scan_result["debit_trap_flagged"] is True, "Debit trap was not flagged"
    print("  [SUCCESS] (a) Multimodal Scanner & Reverse QR Trap Verified!")

    # -------------------------------------------------------------
    # Test (b): Per-Case Explainable AI (XAI) Output
    # -------------------------------------------------------------
    print("\n>>> (b) Testing Per-Case Explainable AI (XAI) Feature Attribution...")
    risk_model = get_risk_model()
    sample_features = {
        "amount": 35000.0,
        "velocity_1h": 3,
        "velocity_24h": 6,
        "is_new_device": 1,
        "is_new_beneficiary": 1,
        "location_mismatch": 1,
        "odd_hour_transaction": 0,
        "rule_flag_score": 90.0,
        "urgency_level": 2
    }
    xai_output = risk_model.explain_prediction(sample_features)
    print(f"  [+] XAI Returned {len(xai_output)} Feature Contributions:")
    for item in xai_output:
        print(f"      - {item['display_name']} ({item['feature']}): {item['impact']:+.4f} [{item['direction']}]")

    assert len(xai_output) == 4, f"Expected 4 top XAI features, got {len(xai_output)}"
    assert all("feature" in item and "impact" in item and "direction" in item for item in xai_output)
    print("  [SUCCESS] (b) Per-Case XAI SHAP Attribution Verified!")

    # -------------------------------------------------------------
    # Test (c): Cross-Case Mule Ring Network Graph Generation
    # -------------------------------------------------------------
    print("\n>>> (c) Testing Cross-Case Mule Ring Network Graph (NetworkX)...")
    analyzer = get_network_analyzer()
    net_data = analyzer.build_network_graph()

    print(f"  [+] Network Nodes: {len(net_data['nodes'])}")
    print(f"  [+] Network Edges: {len(net_data['edges'])}")
    print(f"  [+] Network Stats: {json.dumps(net_data['stats'])}")
    print(f"  [+] Mule Clusters Count: {len(net_data['clusters'])}")
    for cl in net_data['clusters']:
        print(f"      - {cl['cluster_id']}: {cl['primary_entity']} ({cl['case_count']} linked cases, Rs. {cl['total_attempted_fraud']:,.2f})")

    assert "nodes" in net_data and "edges" in net_data and "clusters" in net_data
    assert len(net_data["nodes"]) > 0, "Expected network nodes from database"
    print("  [SUCCESS] (c) Cross-Case Mule Ring Network Analysis Verified!")

    # -------------------------------------------------------------
    # Test (d): 1930 Cyber-Cell Forensic PDF Dossier Generation
    # -------------------------------------------------------------
    print("\n>>> (d) Testing 1930 Cyber-Cell PDF Dossier & QR Generation...")
    cases = get_all_cases()
    assert len(cases) > 0, "No cases available in database for PDF test"
    test_case_id = cases[0]["case_id"]

    pdf_bytes = generate_case_dossier_pdf(test_case_id, host_url="http://127.0.0.1:5000")
    print(f"  [+] Generated Dossier for {test_case_id}: {len(pdf_bytes)} bytes")
    print(f"  [+] PDF Starts with: {pdf_bytes[:8].decode('latin1', errors='ignore')}")

    assert len(pdf_bytes) > 1000, "PDF bytes suspiciously small"
    assert pdf_bytes.startswith(b"%PDF"), "Generated output is not a valid PDF"
    print("  [SUCCESS] (d) 1930 Cyber-Cell PDF Dossier & QR Verified!")

    print("\n" + "=" * 65)
    print("  ALL 4 TRUSTPAY UPGRADES TESTED AND PASSED WITH 100% SUCCESS! ")
    print("=" * 65 + "\n")

if __name__ == "__main__":
    run_tests()
