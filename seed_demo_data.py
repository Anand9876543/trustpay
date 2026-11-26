"""
TrustPay Seed Script: Populates realistic demo cases into SQLite and anchors on blockchain
"""

import sys
import os

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from core.db import init_db, get_all_cases
from core.agent import get_agent
from core.blockchain import get_blockchain_client

init_db()
agent = get_agent()
blockchain = get_blockchain_client()

SAMPLE_CASES = [
    {
        "message": "Your BESCOM electricity connection will be disconnected tonight at 9:30 PM due to unpaid bill of Rs 4,500. Click http://bescom-bill.apk or approve the UPI collect request and enter your UPI PIN to claim a 50% discount refund on your bill.",
        "answers": {
            "q_upi_pin": "Yes, they explicitly told me to enter UPI PIN to receive money",
            "q_beneficiary_known": "They claim to be an official bank/electricity customer support executive",
            "q_urgency_pressure": "Yes, they are rushing me and threatening disconnection/suspension"
        }
    },
    {
        "message": "Hello, I am Captain Rajesh from Indian Army. I want to buy your wooden dining table listed on OLX. I am sending you a QR code of Rs. 28,000. Please scan this QR code immediately using PhonePe to receive the advance payment into your bank.",
        "answers": {
            "q_qr_scan": "Yes, they sent a QR code and told me scanning it will credit my bank",
            "q_beneficiary_known": "No, this is a complete stranger or unverified caller"
        }
    },
    {
        "message": "Dear Customer, your SBI account and debit card are suspended due to pending KYC update. Download AnyDesk support app from http://sbi-quick-kyc.apk and send Rs 10 verification fee.",
        "answers": {
            "q_remote_app": "Yes, they asked me to install an app to 'assist' with verification",
            "q_urgency_pressure": "Yes, they are rushing me and threatening disconnection/suspension"
        }
    },
    {
        "message": "Electricity bill payment of Rs. 1,240 for BESCOM Consumer Account #4819201 paid to verified utility handle electricity.bescom@karnataka via NetBanking.",
        "answers": {
            "q_beneficiary_known": "Yes, this is a trusted friend, family member, or known vendor",
            "q_urgency_pressure": "No, there is no pressure or unusual deadline"
        }
    }
]


def seed():
    existing = get_all_cases()
    if existing:
        print(f"Database already contains {len(existing)} cases.")
        return

    print(">>> Seeding TrustPay Demo Cases into SQLite & Blockchain...")
    for item in SAMPLE_CASES:
        triage = agent.start_investigation(item["message"])
        case_id = triage["case_id"]

        comp = agent.complete_investigation(
            case_id=case_id,
            user_message=item["message"],
            qna_answers=item["answers"],
            features=triage["features"]
        )

        receipt = blockchain.record_incident_on_chain(
            case_id=case_id,
            report_hash=comp["report_hash"],
            risk_category=comp["risk_category"],
            risk_score=comp["risk_score"]
        )

        from core.db import update_case_blockchain_anchor
        update_case_blockchain_anchor(
            case_id=case_id,
            tx_hash=receipt["tx_hash"],
            block_number=receipt["block_number"]
        )

        print(f"  [+] Case {case_id}: {comp['risk_category']} ({comp['risk_score']}/100) -> Tx: {receipt['tx_hash'][:18]}...")

    print(">>> Seeding completed successfully!")


if __name__ == "__main__":
    seed()
