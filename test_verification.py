import sys
import os

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from core.db import get_all_cases, recalculate_case_hash, simulate_tamper_case
from core.blockchain import get_blockchain_client

cases = get_all_cases()
print(f"Total cases in SQLite: {len(cases)}")
case = cases[0]
cid = case["case_id"]
print(f"Testing Case: {cid}")

bc = get_blockchain_client()

# 1. Normal Verification
recalc = recalculate_case_hash(cid)
res = bc.verify_incident_on_chain(cid, recalc["recalculated_hash"])
print(f"Normal Verification Result: {res['status']} (is_valid: {res['is_valid']})")
print(f"Local Recalculated Hash : {recalc['recalculated_hash']}")
print(f"Stored On-Chain Hash    : {res['stored_on_chain_hash']}")

# 2. Tampering Simulation
print("\n--- Simulating Tampering in SQLite ---")
simulate_tamper_case(cid, new_risk_score=5)
recalc_tampered = recalculate_case_hash(cid)
res_tampered = bc.verify_incident_on_chain(cid, recalc_tampered["recalculated_hash"])
print(f"After Tamper Verification Result: {res_tampered['status']} (is_valid: {res_tampered['is_valid']})")
print(f"Tampered Local Hash     : {recalc_tampered['recalculated_hash']}")
print(f"Stored On-Chain Hash    : {res_tampered['stored_on_chain_hash']}")
