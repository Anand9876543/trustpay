"""
TrustPay Agentic AI Assistant
Orchestrates payment risk investigations:
- Ingests suspicious messages, UPI collect requests, QR payment descriptions
- Plans investigation and calls tools: Rules Engine, History Lookup, Risk Model
- Formulates targeted context-specific follow-up questions when context is incomplete
- Updates risk assessment dynamically based on user responses
- Produces an explainable, plain-language incident report with safety recommendations
- Generates canonical report JSON and computes cryptographic SHA-256 digest
"""

import os
import json
import uuid
from typing import Dict, List, Any, Optional

try:
    from core.rules_engine import get_rules_engine
    from core.history_lookup import get_history_lookup
    from ml.risk_model import get_risk_model
    from core.db import compute_report_hash, save_case
except ImportError:
    from .rules_engine import get_rules_engine
    from .history_lookup import get_history_lookup
    from ..ml.risk_model import get_risk_model
    from .db import compute_report_hash, save_case


class TrustPayAgent:
    def __init__(self):
        self.rules_engine = get_rules_engine()
        self.history_tool = get_history_lookup()
        self.risk_model = get_risk_model()

    def start_investigation(self, user_message: str, user_id: str = "USR_DEFAULT") -> Dict[str, Any]:
        """
        Step 1: Initial triage and planning.
        Analyzes message, runs heuristics and beneficiary lookups,
        determines missing context, and returns initial findings + follow-up questions.
        """
        case_id = f"CASE-{uuid.uuid4().hex[:8].upper()}"

        # 1. Execute Rules Engine Tool
        rule_eval = self.rules_engine.evaluate_message(user_message)

        # 2. Extract Entities
        amount = rule_eval["extracted_amount"]
        vpa = rule_eval["extracted_vpa"]

        # 3. Execute History Lookup Tool
        beneficiary_check = self.history_tool.check_beneficiary(vpa)
        user_profile = self.history_tool.get_user_profile(user_id)

        # 4. Formulate targeted, context-specific follow-up questions
        follow_up_questions = self._generate_follow_up_questions(user_message, rule_eval)

        # 5. Formulate initial preliminary features
        initial_features = {
            "amount": amount if amount > 0 else 5000.0,
            "velocity_1h": user_profile["velocity_last_hour"],
            "velocity_24h": user_profile["velocity_last_24h"],
            "is_new_device": 1 if rule_eval["has_remote_app"] else 0,
            "is_new_beneficiary": 1 if beneficiary_check["status"] != "VERIFIED_LEGITIMATE" else 0,
            "location_mismatch": 1 if "circle" in user_message.lower() or "different state" in user_message.lower() else 0,
            "odd_hour_transaction": 0,
            "rule_flag_score": rule_eval["rule_score"],
            "urgency_level": rule_eval["urgency_level"]
        }

        # 6. Preliminary ML Scoring
        preliminary_ml = self.risk_model.predict_risk(initial_features)

        return {
            "case_id": case_id,
            "user_message": user_message,
            "extracted_amount": amount,
            "beneficiary_vpa": vpa,
            "beneficiary_status": beneficiary_check["status"],
            "beneficiary_detail": beneficiary_check["detail"],
            "triggered_rules": rule_eval["triggered_rules"],
            "preliminary_risk_score": preliminary_ml["risk_score"],
            "preliminary_category": preliminary_ml["risk_category"],
            "follow_up_questions": follow_up_questions,
            "features": initial_features,
            "status": "AWAITING_USER_ANSWERS" if follow_up_questions else "COMPLETED"
        }

    def _generate_follow_up_questions(self, message: str, rule_eval: dict) -> List[Dict[str, Any]]:
        """
        Determines what critical facts are unknown and generates 2-3 interactive questions.
        """
        questions = []
        msg_lower = message.lower()

        # Question 1: UPI PIN clarification
        if rule_eval["has_upi_pin_trap"] or "pin" in msg_lower or "collect" in msg_lower or "receive" in msg_lower:
            questions.append({
                "id": "q_upi_pin",
                "question": "Did the sender or caller claim that entering your UPI PIN is required to RECEIVE or CREDIT money to your account?",
                "options": [
                    "Yes, they explicitly told me to enter UPI PIN to receive money",
                    "No, I am initiating a payment to someone",
                    "I am not sure / they sent a payment collect link"
                ],
                "recommended": "Yes, they explicitly told me to enter UPI PIN to receive money"
            })

        # Question 2: QR Code clarification
        if rule_eval["has_qr_trap"] or "qr" in msg_lower or "scan" in msg_lower:
            questions.append({
                "id": "q_qr_scan",
                "question": "Were you asked to scan a QR code sent over WhatsApp, SMS, or OLX/classifieds chat to claim a payment or refund?",
                "options": [
                    "Yes, they sent a QR code and told me scanning it will credit my bank",
                    "No, I am scanning a merchant's standard billing QR in a physical store",
                    "The QR code was sent for an advance payment on OLX/Marketplace"
                ],
                "recommended": "Yes, they sent a QR code and told me scanning it will credit my bank"
            })

        # Question 3: Remote Desktop / Screen Sharing
        if rule_eval["has_remote_app"] or "app" in msg_lower or "support" in msg_lower or "link" in msg_lower:
            questions.append({
                "id": "q_remote_app",
                "question": "Did anyone ask you to install an application (such as AnyDesk, TeamViewer, RustDesk) or download an APK file from a link?",
                "options": [
                    "Yes, they asked me to install an app to 'assist' with verification",
                    "No, no additional apps were mentioned",
                    "They sent a link to download an official-looking update"
                ],
                "recommended": "Yes, they asked me to install an app to 'assist' with verification"
            })

        # Fallback question: Beneficiary familiarity
        if len(questions) < 2:
            questions.append({
                "id": "q_beneficiary_known",
                "question": "Do you personally know this person or have you transacted with this official organization before?",
                "options": [
                    "No, this is a complete stranger or unverified caller",
                    "Yes, this is a trusted friend, family member, or known vendor",
                    "They claim to be an official bank/electricity customer support executive"
                ],
                "recommended": "No, this is a complete stranger or unverified caller"
            })

        if len(questions) < 2:
            questions.append({
                "id": "q_urgency_pressure",
                "question": "Is the person creating extreme urgency, threatening that power will be cut or your account blocked within minutes?",
                "options": [
                    "Yes, they are rushing me and threatening disconnection/suspension",
                    "No, there is no pressure or unusual deadline"
                ],
                "recommended": "Yes, they are rushing me and threatening disconnection/suspension"
            })

        return questions[:3]

    def complete_investigation(
        self,
        case_id: str,
        user_message: str,
        qna_answers: Dict[str, str],
        features: dict
    ) -> Dict[str, Any]:
        """
        Step 2: Synthesize user follow-up answers, update ML features,
        produce final risk score, plain-language reasoning, and canonical report.
        """
        updated_features = dict(features)
        qna_history = []

        # Adjust features based on user responses
        for q_id, answer in qna_answers.items():
            qna_history.append({"question_id": q_id, "answer": answer})
            ans_lower = answer.lower()

            if "upi pin to receive money" in ans_lower or "pin to receive" in ans_lower:
                updated_features["rule_flag_score"] = min(100, updated_features.get("rule_flag_score", 0) + 40)
                updated_features["urgency_level"] = max(2, updated_features.get("urgency_level", 0))

            if "qr code and told me scanning it will credit" in ans_lower or "olx" in ans_lower:
                updated_features["rule_flag_score"] = min(100, updated_features.get("rule_flag_score", 0) + 35)
                updated_features["is_new_beneficiary"] = 1

            if "install an app to 'assist'" in ans_lower or "download an official-looking update" in ans_lower:
                updated_features["is_new_device"] = 1
                updated_features["rule_flag_score"] = min(100, updated_features.get("rule_flag_score", 0) + 35)

            if "complete stranger" in ans_lower or "claim to be an official bank" in ans_lower:
                updated_features["is_new_beneficiary"] = 1
                updated_features["location_mismatch"] = 1

            if "rushing me and threatening" in ans_lower:
                updated_features["urgency_level"] = 2

        # Run Final ML Risk Prediction
        ml_result = self.risk_model.predict_risk(updated_features)
        risk_score = ml_result["risk_score"]
        risk_category = ml_result["risk_category"]
        prob_fraud = ml_result["risk_probability"]

        # Generate Plain-Language Findings & Explanation
        explanation = self._build_plain_language_explanation(
            user_message, risk_category, risk_score, updated_features, qna_answers
        )

        # Generate Actionable Safety Recommendations
        recommendations = self._build_safety_recommendations(
            risk_category, updated_features, qna_answers
        )

        amount = float(updated_features.get("amount", 0.0))
        beneficiary_vpa = self.rules_engine._extract_vpa(user_message)

        # Construct Canonical Report (Sorted deterministically for hashing)
        canonical_report = {
            "case_id": case_id,
            "risk_score": risk_score,
            "risk_category": risk_category,
            "amount": amount,
            "beneficiary_vpa": beneficiary_vpa,
            "explanation": explanation,
            "recommendations": recommendations
        }

        # Compute SHA-256 Digest
        report_hash = compute_report_hash(canonical_report)

        # Save to SQLite Off-Chain Database
        xai_breakdown = ml_result.get("xai_breakdown", [])
        save_case(
            case_id=case_id,
            user_message=user_message,
            extracted_amount=amount,
            beneficiary_vpa=beneficiary_vpa,
            qna_history=qna_history,
            features=updated_features,
            risk_score=risk_score,
            risk_category=risk_category,
            ml_probability=prob_fraud,
            explanation=explanation,
            recommendations=recommendations,
            canonical_report=canonical_report,
            report_hash=report_hash,
            xai_breakdown=xai_breakdown
        )

        return {
            "case_id": case_id,
            "risk_score": risk_score,
            "risk_category": risk_category,
            "ml_probability": prob_fraud,
            "contributing_factors": ml_result["contributing_factors"],
            "xai_breakdown": xai_breakdown,
            "explanation": explanation,
            "recommendations": recommendations,
            "canonical_report": canonical_report,
            "report_hash": report_hash,
            "status": "READY_FOR_BLOCKCHAIN_ANCHOR"
        }

    def _build_plain_language_explanation(
        self,
        message: str,
        category: str,
        score: int,
        features: dict,
        answers: dict
    ) -> str:
        points = []
        if category in ["HIGH", "CRITICAL"]:
            points.append(f"TrustPay AI has flagged this transaction with a {category} Risk Score of {score}/100.")
            
            # Check for UPI PIN fraud
            if any("upi pin" in str(v).lower() for v in answers.values()) or features.get("rule_flag_score", 0) >= 50:
                points.append(
                    "CRITICAL SCAM INDICATOR: You were prompted to enter your UPI PIN. "
                    "Remember: In the UPI payment architecture, you NEVER enter your PIN to receive money. "
                    "Entering your PIN authorises an immediate debit from your account into the attacker's wallet."
                )

            # Check for QR code fraud
            if any("qr" in str(v).lower() for v in answers.values()):
                points.append(
                    "REVERSE QR CODE EXPLOIT: Scanning a QR code is strictly a payment initiation mechanism. "
                    "Scammers send QR codes under the guise of an 'advance payment' or 'refund', which instantly debits your account."
                )

            # Check for Remote Desktop
            if any("install an app" in str(v).lower() for v in answers.values()) or features.get("is_new_device") == 1:
                points.append(
                    "MALICIOUS SCREEN ACCESS DETECTED: The request to download remote software (such as AnyDesk or an unverified APK) "
                    "is designed to compromise two-factor authentication OTPs and drain banking apps silently."
                )

            if features.get("urgency_level", 0) == 2:
                points.append(
                    "PSYCHOLOGICAL COERCION: The fraudster employs artificial urgency (e.g. threatening service cancellation or immediate block) "
                    "to prevent you from independently verifying the claim with your bank."
                )
        elif category == "MEDIUM":
            points.append(
                f"TrustPay AI has evaluated this transaction as MODERATE RISK ({score}/100). "
                "While no overt scam keywords were confirmed, the payment involves an unverified new beneficiary or unusual transfer size. "
                "Proceed with caution and confirm the recipient's identity through an alternate channel before paying."
            )
        else:
            points.append(
                f"TrustPay AI has evaluated this transaction as LOW RISK ({score}/100). "
                "The transaction parameters, recipient profile, and instructions align with normal legitimate digital payment behavior."
            )

        return " \n\n".join(points)

    def _build_safety_recommendations(
        self,
        category: str,
        features: dict,
        answers: dict
    ) -> str:
        recs = []
        if category in ["HIGH", "CRITICAL"]:
            recs.append("1. DO NOT ENTER YOUR UPI PIN: Immediately cancel any pending collect requests on Google Pay, PhonePe, or Paytm.")
            recs.append("2. DO NOT SCAN ANY RECEIVED QR CODE: Delete any QR code images received via WhatsApp or chat.")
            recs.append("3. DO NOT INSTALL SCREEN-SHARING APPS: If AnyDesk/TeamViewer was downloaded, uninstall it immediately and turn off Wi-Fi/Mobile Data.")
            recs.append("4. BLOCK THE SENDER: Block the fraudster's phone number and report the UPI ID inside your payment app.")
            recs.append("5. REPORT TO CYBERCRIME: Lodge an immediate complaint on the National Cyber Crime Reporting Portal (cybercrime.gov.in) or call the Cyber Helpline at 1930.")
        elif category == "MEDIUM":
            recs.append("1. Verify the recipient's identity by calling them on a known, verified phone number before transferring funds.")
            recs.append("2. Test with a nominal token amount (₹1) first if transacting with an unknown seller for the first time.")
            recs.append("3. Never approve a UPI payment request unless you are expecting an invoice.")
        else:
            recs.append("1. Standard security hygiene: Always verify the merchant name displayed on the payment confirmation screen.")
            recs.append("2. Never disclose your UPI PIN or banking passwords to anyone claiming to be a customer support representative.")

        return " \n".join(recs)


_agent_instance = None

def get_agent() -> TrustPayAgent:
    global _agent_instance
    if _agent_instance is None:
        _agent_instance = TrustPayAgent()
    return _agent_instance
