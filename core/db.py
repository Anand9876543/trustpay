"""
TrustPay Off-Chain Storage (SQLite)
Manages incident investigation records, Q&A history, reports, and cryptographic hashes.
Personal identifiable info (PII) and full messages remain strictly off-chain in this database.
"""

import os
import shutil
import sqlite3
import json
import hashlib
from datetime import datetime
from typing import List, Dict, Optional, Any

DB_DIR = os.path.dirname(os.path.abspath(__file__))
BUNDLED_DB_PATH = os.path.join(DB_DIR, "trustpay.db")

if os.environ.get("VERCEL"):
    DB_PATH = "/tmp/trustpay.db"
    if not os.path.exists(DB_PATH) and os.path.exists(BUNDLED_DB_PATH):
        shutil.copy2(BUNDLED_DB_PATH, DB_PATH)
else:
    DB_PATH = BUNDLED_DB_PATH


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            user_message TEXT NOT NULL,
            extracted_amount REAL DEFAULT 0.0,
            beneficiary_vpa TEXT,
            qna_history TEXT,                -- JSON string of follow-up questions and answers
            features_json TEXT,              -- JSON string of ML input features
            risk_score INTEGER NOT NULL,      -- 0 to 100
            risk_category TEXT NOT NULL,     -- LOW, MEDIUM, HIGH, CRITICAL
            ml_probability REAL NOT NULL,    -- 0.0 to 1.0
            explanation TEXT NOT NULL,       -- Plain language reasoning
            recommendations TEXT NOT NULL,   -- Plain language recommendations
            canonical_report TEXT NOT NULL,  -- Structured canonical JSON for hashing
            report_hash TEXT NOT NULL,       -- SHA-256 digest of canonical_report
            blockchain_status TEXT DEFAULT 'PENDING', -- PENDING, ANCHORED
            blockchain_tx_hash TEXT,
            blockchain_block_number INTEGER,
            is_tampered INTEGER DEFAULT 0,   -- Flag for presentation demo
            xai_breakdown TEXT               -- JSON string of Explainable AI (SHAP) feature contributions
        )
    """)

    # Check and apply schema migration for existing databases
    cursor.execute("PRAGMA table_info(cases)")
    existing_cols = [row[1] for row in cursor.fetchall()]
    if "xai_breakdown" not in existing_cols:
        cursor.execute("ALTER TABLE cases ADD COLUMN xai_breakdown TEXT")
        print("[Migration] Added 'xai_breakdown' column to 'cases' table.")

    conn.commit()
    conn.close()
    print(f"[OK] Database initialized at: {DB_PATH}")


def compute_report_hash(canonical_dict: dict) -> str:
    """
    Computes deterministic SHA-256 hash of the canonical incident report dictionary.
    Keys are sorted to guarantee reproducibility.
    """
    canonical_json_str = json.dumps(canonical_dict, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical_json_str.encode("utf-8")).hexdigest()


def save_case(
    case_id: str,
    user_message: str,
    extracted_amount: float,
    beneficiary_vpa: str,
    qna_history: list,
    features: dict,
    risk_score: int,
    risk_category: str,
    ml_probability: float,
    explanation: str,
    recommendations: str,
    canonical_report: dict,
    report_hash: str,
    xai_breakdown: Optional[list] = None
) -> dict:
    conn = get_db_connection()
    cursor = conn.cursor()

    now_iso = datetime.utcnow().isoformat() + "Z"

    cursor.execute("""
        INSERT INTO cases (
            case_id, created_at, user_message, extracted_amount, beneficiary_vpa,
            qna_history, features_json, risk_score, risk_category, ml_probability,
            explanation, recommendations, canonical_report, report_hash,
            blockchain_status, is_tampered, xai_breakdown
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', 0, ?)
        ON CONFLICT(case_id) DO UPDATE SET
            qna_history=excluded.qna_history,
            features_json=excluded.features_json,
            risk_score=excluded.risk_score,
            risk_category=excluded.risk_category,
            ml_probability=excluded.ml_probability,
            explanation=excluded.explanation,
            recommendations=excluded.recommendations,
            canonical_report=excluded.canonical_report,
            report_hash=excluded.report_hash,
            xai_breakdown=excluded.xai_breakdown
    """, (
        case_id,
        now_iso,
        user_message,
        extracted_amount,
        beneficiary_vpa,
        json.dumps(qna_history),
        json.dumps(features),
        risk_score,
        risk_category,
        ml_probability,
        explanation,
        recommendations,
        json.dumps(canonical_report),
        report_hash,
        json.dumps(xai_breakdown or [])
    ))

    conn.commit()
    conn.close()

    return {"case_id": case_id, "report_hash": report_hash, "created_at": now_iso}


def update_case_blockchain_anchor(
    case_id: str,
    tx_hash: str,
    block_number: int
):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE cases
        SET blockchain_status = 'ANCHORED',
            blockchain_tx_hash = ?,
            blockchain_block_number = ?
        WHERE case_id = ?
    """, (tx_hash, block_number, case_id))
    conn.commit()
    conn.close()


def get_case(case_id: str) -> Optional[dict]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        return None

    data = dict(row)
    data["qna_history"] = json.loads(data["qna_history"] or "[]")
    data["features"] = json.loads(data["features_json"] or "{}")
    data["canonical_report"] = json.loads(data["canonical_report"] or "{}")
    data["xai_breakdown"] = json.loads(data.get("xai_breakdown") or "[]")
    return data


def get_all_cases() -> List[dict]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM cases ORDER BY created_at DESC")
    rows = cursor.fetchall()
    conn.close()

    results = []
    for r in rows:
        d = dict(r)
        d["qna_history"] = json.loads(d["qna_history"] or "[]")
        d["features"] = json.loads(d["features_json"] or "{}")
        try:
            d["canonical_report"] = json.loads(d["canonical_report"] or "{}")
        except:
            d["canonical_report"] = {}
        d["xai_breakdown"] = json.loads(d.get("xai_breakdown") or "[]")
        results.append(d)
    return results


def recalculate_case_hash(case_id: str) -> Optional[dict]:
    """
    Recalculates the SHA-256 hash from the CURRENT database content of the case.
    If someone tampered with the risk_score, extracted_amount, or summary in SQLite,
    the recalculated hash will NOT match the stored hash or the on-chain hash!
    """
    case = get_case(case_id)
    if not case:
        return None

    # Reconstruct canonical report dictionary from current DB fields
    canonical = {
        "case_id": case["case_id"],
        "risk_score": case["risk_score"],
        "risk_category": case["risk_category"],
        "amount": case["extracted_amount"],
        "beneficiary_vpa": case["beneficiary_vpa"],
        "explanation": case["explanation"],
        "recommendations": case["recommendations"]
    }

    recalculated_hash = compute_report_hash(canonical)
    original_stored_hash = case["report_hash"]

    is_locally_altered = (recalculated_hash != original_stored_hash)

    return {
        "case_id": case_id,
        "recalculated_hash": recalculated_hash,
        "original_stored_hash": original_stored_hash,
        "is_locally_altered": is_locally_altered,
        "blockchain_tx_hash": case.get("blockchain_tx_hash"),
        "blockchain_status": case.get("blockchain_status")
    }


def simulate_tamper_case(case_id: str, new_risk_score: int = 10, new_amount: float = 100.0) -> dict:
    """
    Demonstration utility for Project Presentation:
    Simulates a malicious actor secretly modifying an incident record in the database
    (e.g. changing High Risk to Low Risk to conceal a fraud incident).
    Because the blockchain holds the immutable cryptographic hash, this tampering
    will be immediately caught and flagged in the Analyst Dashboard!
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE cases
        SET risk_score = ?,
            risk_category = 'LOW (TAMPERED)',
            extracted_amount = ?,
            explanation = 'TAMPERED: All risk flags manually cleared by rogue insider.',
            is_tampered = 1
        WHERE case_id = ?
    """, (new_risk_score, new_amount, case_id))

    conn.commit()
    conn.close()

    return {"status": "tampered", "case_id": case_id, "new_risk_score": new_risk_score}


# Initialize DB on module load
init_db()
