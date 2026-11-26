"""
TrustPay Analyst Dashboard (Streamlit)
Interactive interface for fraud investigators and compliance auditors.
Displays risk scores, AI agent explanations, and on-chain cryptographic verification status.
Course: 24CSE57 Societal Based Mini Project
Authors: Anand (1NH24CS019) & Anirudh Makam (1NH24CS021)
Guide: Dr. Soja Rani S, Dept of CSE, NHCE
"""

import os
import json
import pandas as pd

try:
    import streamlit as st
except ImportError:
    print("Streamlit is not installed in the environment. Please run: pip install streamlit")
    st = None

from core.db import (
    init_db, get_all_cases, get_case, recalculate_case_hash,
    simulate_tamper_case
)
from core.blockchain import get_blockchain_client

# Initialize SQLite and Blockchain client
init_db()
blockchain = get_blockchain_client()

EVAL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ml", "evaluation_results.json")


def main():
    if st is None:
        return

    st.set_page_config(
        page_title="TrustPay - Analyst Risk & Blockchain Audit Dashboard",
        page_icon="🛡️",
        layout="wide"
    )

    # Top Header
    st.markdown("""
        <div style="background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%); padding: 24px; border-radius: 12px; margin-bottom: 24px; border-left: 6px solid #6366f1;">
            <h1 style="color: #ffffff; margin: 0; font-size: 28px;">🛡️ TrustPay: Payment Risk Investigation & Blockchain Audit</h1>
            <p style="color: #cbd5e1; margin: 8px 0 0 0; font-size: 14px;">
                Agentic AI Assistant for Payment Risk Investigation with Blockchain-Based Incident Verification
                <br>
                <strong>Academic Project:</strong> 24CSE57 Societal Based Mini Project | NHCE Dept. of CSE
                <br>
                <strong>Authors:</strong> Anand (1NH24CS019) & Anirudh Makam (1NH24CS021) | <strong>Guide:</strong> Dr. Soja Rani S
            </p>
        </div>
    """, unsafe_allow_html=True)

    # Fetch cases
    cases = get_all_cases()

    # Top Metric KPI Cards
    col1, col2, col3, col4 = st.columns(4)

    total_cases = len(cases)
    high_critical = sum(1 for c in cases if c.get("risk_category") in ["HIGH", "CRITICAL"])
    anchored_count = sum(1 for c in cases if c.get("blockchain_status") == "ANCHORED")
    avg_score = round(sum(c.get("risk_score", 0) for c in cases) / total_cases, 1) if total_cases > 0 else 0

    with col1:
        st.metric("Total Investigated Cases", total_cases)
    with col2:
        st.metric("High / Critical Risk Flags", high_critical, delta=f"{(high_critical/total_cases*100):.0f}%" if total_cases else "0%")
    with col3:
        st.metric("Anchored On Blockchain", anchored_count)
    with col4:
        st.metric("Average Risk Score", f"{avg_score} / 100")

    # Tabs
    tab1, tab2, tab3 = st.tabs(["📋 Incident Case Ledger & Audit", "🔍 On-Chain Integrity Verification", "📊 ML Evaluation & Metrics"])

    # -------------------------------------------------------------
    # TAB 1: Incident Case Ledger
    # -------------------------------------------------------------
    with tab1:
        st.subheader("Off-Chain SQLite Incident Database")
        if not cases:
            st.info("No cases investigated yet. Visit the user interface to submit suspicious payment requests.")
        else:
            table_data = []
            for c in cases:
                table_data.append({
                    "Case ID": c["case_id"],
                    "Risk Score": f"{c['risk_score']}/100",
                    "Category": c["risk_category"],
                    "Amount (₹)": f"₹{c['extracted_amount']:,.2f}",
                    "Beneficiary": c.get("beneficiary_vpa") or "N/A",
                    "Blockchain Status": c.get("blockchain_status", "PENDING"),
                    "Report Hash (SHA-256)": c["report_hash"][:16] + "...",
                    "Created At": c["created_at"][:19]
                })
            df = pd.DataFrame(table_data)
            st.dataframe(df, use_container_width=True)

    # -------------------------------------------------------------
    # TAB 2: On-Chain Integrity Verification
    # -------------------------------------------------------------
    with tab2:
        st.subheader("Cryptographic Integrity Verification (Zero-Trust Audit)")
        st.markdown("""
            This panel verifies the authenticity of local incident reports against the immutable Hardhat blockchain.
            <ol>
                <li>The system recalculates the deterministic SHA-256 hash from the local SQLite record.</li>
                <li>It queries the smart contract <code>verifyIncident(caseId, hash)</code>.</li>
                <li>If an attacker or rogue insider altered the risk score, the hashes mismatch and raise a <strong>TAMPERED</strong> alert.</li>
            </ol>
        """, unsafe_allow_html=True)

        if not cases:
            st.warning("No cases available to audit.")
        else:
            case_ids = [c["case_id"] for c in cases]
            selected_case_id = st.selectbox("Select Case to Audit:", case_ids)
            selected_case = get_case(selected_case_id)

            col_a, col_b = st.columns([2, 1])

            with col_a:
                st.markdown(f"### Case Details: `{selected_case_id}`")
                st.write(f"**Submitted Message:** {selected_case['user_message']}")
                st.write(f"**Risk Category:** `{selected_case['risk_category']}` | **Score:** `{selected_case['risk_score']}/100`")
                st.write(f"**Beneficiary VPA:** `{selected_case['beneficiary_vpa']}` | **Amount:** `₹{selected_case['extracted_amount']:,.2f}`")
                st.write(f"**AI Findings:** {selected_case['explanation']}")
                st.write(f"**Safety Recommendations:** \n{selected_case['recommendations']}")

                with st.expander("View Canonical Report (Input to SHA-256)"):
                    st.json(selected_case.get("canonical_report", {}))

            with col_b:
                st.markdown("### Blockchain Actions")

                # Action 1: Verify on Blockchain
                if st.button("🛡️ Verify Integrity on Blockchain", type="primary", use_container_width=True):
                    recalc = recalculate_case_hash(selected_case_id)
                    recalc_hash = recalc["recalculated_hash"]
                    result = blockchain.verify_incident_on_chain(selected_case_id, recalc_hash)

                    if result.get("is_valid"):
                        st.success("✅ **VERIFIED: Report is 100% Authentic and Untouched!**")
                        st.markdown(f"""
                            - **Local SHA-256 Hash:** `{recalc_hash}`
                            - **On-Chain Hash:** `{result.get('stored_on_chain_hash')}`
                            - **Blockchain Mode:** `{result.get('mode')}`
                            - **Ledger Match:** Exact Match (keccak256 == true)
                        """)
                    else:
                        st.error("🚨 **CRITICAL ALERT: TAMPERED RECORD DETECTED!**")
                        st.markdown(f"""
                            - **Recalculated Local Hash:** `{recalc_hash}`
                            - **Immutable On-Chain Hash:** `{result.get('stored_on_chain_hash')}`
                            - **Audit Result:** Hashes do not match! The database record has been illicitly modified!
                        """)

                st.markdown("---")
                st.markdown("#### 🧪 Presentation Demo Tool")
                st.caption("Click below to simulate a malicious insider modifying this case in SQLite without updating the blockchain.")

                if st.button("⚠️ Simulate Malicious Tampering in SQLite", use_container_width=True):
                    simulate_tamper_case(selected_case_id)
                    st.warning(f"Modified Case `{selected_case_id}` in SQLite (Risk Score set to 10, Explanation wiped). Now click 'Verify Integrity' above to test tamper detection!")

    # -------------------------------------------------------------
    # TAB 3: ML Evaluation & Metrics
    # -------------------------------------------------------------
    with tab3:
        st.subheader("Machine Learning Fraud Detection Performance")
        if os.path.exists(EVAL_PATH):
            with open(EVAL_PATH, "r") as f:
                eval_data = json.load(f)

            col_m1, col_m2, col_m3 = st.columns(3)
            rf_metrics = eval_data.get("Random Forest", {})
            lr_metrics = eval_data.get("Logistic Regression", {})
            iso_metrics = eval_data.get("Isolation Forest", {})

            with col_m1:
                st.markdown("### 🌲 Random Forest (Chosen)")
                st.metric("Accuracy", f"{rf_metrics.get('accuracy', 0)*100:.2f}%")
                st.metric("Precision", f"{rf_metrics.get('precision', 0)*100:.2f}%")
                st.metric("Recall", f"{rf_metrics.get('recall', 0)*100:.2f}%")
                st.metric("F1-Score", f"{rf_metrics.get('f1_score', 0)*100:.2f}%")

            with col_m2:
                st.markdown("### 📈 Logistic Regression")
                st.metric("Accuracy", f"{lr_metrics.get('accuracy', 0)*100:.2f}%")
                st.metric("Precision", f"{lr_metrics.get('precision', 0)*100:.2f}%")
                st.metric("Recall", f"{lr_metrics.get('recall', 0)*100:.2f}%")
                st.metric("F1-Score", f"{lr_metrics.get('f1_score', 0)*100:.2f}%")

            with col_m3:
                st.markdown("### 🔍 Isolation Forest")
                st.metric("Accuracy", f"{iso_metrics.get('accuracy', 0)*100:.2f}%")
                st.metric("Precision", f"{iso_metrics.get('precision', 0)*100:.2f}%")
                st.metric("Recall", f"{iso_metrics.get('recall', 0)*100:.2f}%")
                st.metric("F1-Score", f"{iso_metrics.get('f1_score', 0)*100:.2f}%")

            st.markdown("---")
            st.markdown("### Confusion Matrix (Random Forest)")
            cm = rf_metrics.get("confusion_matrix", {})
            c_col1, c_col2 = st.columns(2)
            with c_col1:
                st.markdown(f"""
                    | Metric | Count | Description |
                    | :--- | :--- | :--- |
                    | **True Negatives (TN)** | `{cm.get('true_negatives')}` | Legitimate transactions correctly passed |
                    | **False Positives (FP)** | `{cm.get('false_positives')}` | Legitimate transactions falsely flagged |
                    | **False Negatives (FN)** | `{cm.get('false_negatives')}` | Fraudulent transactions missed |
                    | **True Positives (TP)** | `{cm.get('true_positives')}` | Fraudulent transactions successfully caught |
                """)
            with c_col2:
                st.markdown("### Top Feature Importances")
                fi = eval_data.get("feature_importances", {})
                fi_df = pd.DataFrame(list(fi.items()), columns=["Feature", "Importance"]).sort_values(by="Importance", ascending=False)
                st.dataframe(fi_df, use_container_width=True)
        else:
            st.info("Evaluation metrics file not found. Run python ml/evaluate_model.py to populate.")


if __name__ == "__main__":
    main()
