"""
TrustPay End-to-End Verification Script
Tests all major endpoints, features, and integration points.
Run from project root: python run_e2e_tests.py
"""
import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

PASS = "\033[92m[PASS]\033[0m"
FAIL = "\033[91m[FAIL]\033[0m"
INFO = "\033[94m[INFO]\033[0m"
SECTION = "\033[95m"
RESET = "\033[0m"

results = []

def check(name, condition, detail=""):
    status = PASS if condition else FAIL
    print(f"  {status} {name}" + (f"  — {detail}" if detail else ""))
    results.append((name, condition))


print(f"\n{SECTION}{'='*60}")
print(f"  TrustPay End-to-End Verification Suite")
print(f"{'='*60}{RESET}")

# ── 1. Flask App Import ───────────────────────────────────────
print(f"\n{SECTION}[1] Flask Application & Routes{RESET}")
try:
    from app import app
    client = app.test_client()

    expected_routes = [
        "/", "/dashboard", "/api/investigate", "/api/complete_investigation",
        "/api/anchor_to_blockchain", "/api/cases", "/api/chat",
        "/api/mule-network", "/api/scan_image", "/api/status",
        "/api/tamper_case", "/api/verify_case", "/api/metrics"
    ]
    actual_routes = [r.rule for r in app.url_map.iter_rules()]
    for route in expected_routes:
        check(f"Route exists: {route}", route in actual_routes)
except Exception as e:
    check("Flask app import", False, str(e))
    sys.exit(1)

# ── 2. Core Page Endpoints ────────────────────────────────────
print(f"\n{SECTION}[2] Core Page Endpoints (HTTP 200){RESET}")
for path, label in [("/", "User Portal"), ("/dashboard", "Analyst Dashboard")]:
    try:
        res = client.get(path)
        check(f"GET {path} ({label})", res.status_code == 200, f"status={res.status_code}")
    except Exception as e:
        check(f"GET {path}", False, str(e))

# ── 3. Template Content Verification ─────────────────────────
print(f"\n{SECTION}[3] Template Integrity (IDs & Chat Drawer){RESET}")
index_res = client.get("/")
index_html = index_res.data.decode("utf-8")
dash_res = client.get("/dashboard")
dash_html = dash_res.data.decode("utf-8")

critical_index_ids = [
    "messageInput", "dropZone", "imageFileInput", "scanPreviewBox",
    "questionCard", "verdictCard", "riskCategoryBadge", "riskScoreValue",
    "factorsList", "findingsText", "recommendationsText",
    "btnDownloadDossier", "btnAnchorBlockchain", "blockchainCard",
    "bcReportHash", "bcTxHash", "geminiChatDrawer", "geminiChatMessages",
    "geminiChatInput", "gemini-chat-toggle"
]
for eid in critical_index_ids:
    check(f"index.html has #{eid}", eid in index_html)

critical_dash_ids = [
    "ledgerTab", "auditTab", "networkTab", "metricsTab",
    "filterInput", "casesTableBody", "auditCaseSelect", "btnVerifyIntegrity",
    "xaiBreakdownSection", "xaiBarsContainer", "auditActionsRow",
    "btnDownloadDossierModal", "verificationResultBox", "networkGraphContainer",
    "muleClustersList", "kpiTotal", "kpiHighCritical", "kpiAnchored",
    "geminiChatDrawer", "geminiChatInput"
]
for eid in critical_dash_ids:
    check(f"dashboard.html has #{eid}", eid in dash_html)

check("index.html loads chat.js", "chat.js" in index_html)
check("dashboard.html loads chart.js or vis-network", "vis-network" in dash_html or "Chart.js" in dash_html)

# ── 4. Gemini Chat API ────────────────────────────────────────
print(f"\n{SECTION}[4] Gemini Chat API (/api/chat){RESET}")
try:
    res = client.post("/api/chat", json={"message": "What is a Reverse QR Code scam?"})
    data = res.get_json()
    check("POST /api/chat returns 200", res.status_code == 200)
    check("Reply contains relevant content", "QR" in data.get("reply", "") or "PIN" in data.get("reply", ""), data.get("reply", "")[:80])

    res2 = client.post("/api/chat", json={"message": "I lost money, what is 1930?"})
    data2 = res2.get_json()
    check("Reply for emergency contains 1930", "1930" in data2.get("reply", ""))
except Exception as e:
    check("Chat API", False, str(e))

# ── 5. Mule Network Graph API ─────────────────────────────────
print(f"\n{SECTION}[5] Mule Network Graph API (/api/mule-network){RESET}")
try:
    res = client.get("/api/mule-network")
    check("GET /api/mule-network returns 200", res.status_code == 200)
    data = res.get_json()
    check("Response has 'nodes' key", "nodes" in data)
    check("Response has 'edges' key", "edges" in data)
    print(f"  {INFO} Network: {len(data.get('nodes', []))} nodes, {len(data.get('edges', []))} edges")
except Exception as e:
    check("Mule network API", False, str(e))

# ── 6. PDF Dossier with ₹ Symbol ─────────────────────────────
print(f"\n{SECTION}[6] PDF Dossier Generation with Rupee Symbol{RESET}")
try:
    # Check if our test case exists, if not create it
    from core.db import get_case, save_case
    cid = "TEST-RUPEE-CASE-1"
    case = get_case(cid)
    if not case:
        import hashlib, json as js
        canonical = {"case_id": cid, "amount": 4500.0}
        rhash = hashlib.sha256(js.dumps(canonical, sort_keys=True).encode()).hexdigest()
        save_case(
            case_id=cid, user_message="Received QR code asking for Rs 4,500 urgently",
            extracted_amount=4500.0, beneficiary_vpa="fraudster@upi",
            qna_history=[], features={"amount": 4500.0}, risk_score=85,
            risk_category="HIGH RISK", ml_probability=0.85,
            explanation="Reverse QR debit trap detected. Amount: Rs 4,500.",
            recommendations="Do not enter UPI PIN. Call 1930.",
            canonical_report=canonical, report_hash=rhash,
            xai_breakdown=[{"feature": "amount", "impact": 0.35, "direction": "increases_risk"}]
        )
    res = client.get(f"/api/case/{cid}/dossier")
    check("GET /api/case/dossier returns 200", res.status_code == 200, f"status={res.status_code}")
    check("Response is valid PDF (%PDF-)", res.data[:5] == b"%PDF-", f"got={res.data[:8]}")
    check("PDF size reasonable (>10KB)", len(res.data) > 10000, f"size={len(res.data)} bytes")
    check("Content-Type is application/pdf", "application/pdf" in res.content_type)
    print(f"  {INFO} PDF size: {len(res.data):,} bytes")
except Exception as e:
    check("PDF dossier with rupee symbol", False, str(e))

# ── 7. Public Verification Page ───────────────────────────────
print(f"\n{SECTION}[7] Public Verification Page (/verify/<case_id>){RESET}")
try:
    res = client.get(f"/verify/{cid}")
    check("GET /verify/<case_id> returns 200", res.status_code == 200, f"status={res.status_code}")
    page = res.data.decode("utf-8", errors="replace")
    check("Verify page contains case_id", cid in page)
except Exception as e:
    check("Public verify page", False, str(e))

# ── 8. API Status Check ───────────────────────────────────────
print(f"\n{SECTION}[8] System Status API{RESET}")
try:
    res = client.get("/api/status")
    check("GET /api/status returns 200", res.status_code == 200)
    data = res.get_json()
    check("Status is ONLINE", data.get("status") == "ONLINE")
    mode = data.get("blockchain", {}).get("mode", "?")
    print(f"  {INFO} Blockchain mode: {mode}")
except Exception as e:
    check("Status API", False, str(e))

# ── 9. Static Assets ──────────────────────────────────────────
print(f"\n{SECTION}[9] Static Assets{RESET}")
for asset, label in [
    ("/static/css/style.css", "Main CSS"),
    ("/static/js/app.js", "App JS"),
    ("/static/js/dashboard.js", "Dashboard JS"),
    ("/static/js/chat.js", "Chat Drawer JS"),
]:
    try:
        res = client.get(asset)
        check(f"{label} ({asset})", res.status_code == 200, f"status={res.status_code}")
    except Exception as e:
        check(label, False, str(e))

css_res = client.get("/static/css/style.css")
css = css_res.data.decode("utf-8")
for cls in ["gemini-chat-drawer", "gemini-chat-toggle", "risk-badge.critical", "status-badge.tampered", "status-badge.verified"]:
    check(f"CSS has .{cls.replace('.', ' .')}", cls in css)

# ── 10. XAI Breakdown Verification ───────────────────────────
print(f"\n{SECTION}[10] XAI (Explainable AI) in DB{RESET}")
try:
    from core.db import get_case
    case_data = get_case(cid)
    xai = case_data.get("xai_breakdown") if case_data else None
    if isinstance(xai, str):
        import json as jmod
        xai = jmod.loads(xai)
    check("Case has xai_breakdown stored", bool(xai))
    if xai:
        check("XAI entry has 'feature' field", "feature" in xai[0])
        check("XAI entry has 'impact' field", "impact" in xai[0])
        check("XAI entry has 'direction' field", "direction" in xai[0])
        print(f"  {INFO} Top XAI factor: {xai[0]}")
except Exception as e:
    check("XAI breakdown in DB", False, str(e))

# ── Summary ───────────────────────────────────────────────────
print(f"\n{SECTION}{'='*60}")
passed = sum(1 for _, ok in results if ok)
total = len(results)
print(f"  RESULTS: {passed}/{total} tests passed")
if passed == total:
    print(f"  \033[92mALL TESTS PASSED — TrustPay is fully operational!\033[0m")
else:
    failed = [(n, ok) for n, ok in results if not ok]
    print(f"  \033[91m{len(failed)} tests FAILED:\033[0m")
    for name, _ in failed:
        print(f"    - {name}")
print(f"{'='*60}{RESET}\n")

sys.exit(0 if passed == total else 1)
