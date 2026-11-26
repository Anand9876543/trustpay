"""
TrustPay Gemini & Cyber-Security AI Assistant
Provides real-time conversational assistance regarding payment fraud,
UPI security, Helpline 1930 freezing protocols, and blockchain cryptographic verification.
Supports Google Gemini API via official SDK / REST API if GEMINI_API_KEY is configured,
with an expert cybersecurity intelligence fallback for guaranteed 24/7 zero-crash availability.
"""

import os
import re
from typing import Optional, List, Dict, Any

GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()


def query_gemini_api(prompt: str, history: Optional[List[Dict[str, str]]] = None) -> Optional[str]:
    """Attempts to call Google Gemini API if key is available"""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None

    try:
        # Try google.genai or google.generativeai
        try:
            from google import genai
            client = genai.Client(api_key=api_key)
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
            )
            if response and response.text:
                return response.text
        except Exception:
            pass

        try:
            import google.generativeai as gai
            gai.configure(api_key=api_key)
            model = gai.GenerativeModel("gemini-1.5-flash")
            resp = model.generate_content(prompt)
            if resp and resp.text:
                return resp.text
        except Exception:
            pass

    except Exception as e:
        print(f"[Gemini Assistant] API call skipped/failed: {e}")

    return None


def get_expert_ai_reply(user_message: str) -> str:
    """
    Expert rule-guided cybersecurity intelligence system.
    Answers real-world digital payment fraud, 1930 procedures, and forensic blockchain questions.
    """
    msg = user_message.lower().strip()

    # 1. Money debited / Golden Hour / Emergency Action
    if any(k in msg for k in ["debited", "lost money", "scammed", "money deducted", "cheated", "freeze", "golden hour", "recover money"]):
        return (
            "🚨 **URGENT EMERGENCY ACTION (GOLDEN HOUR PROTOCOL):**\n\n"
            "1. **Call 1930 immediately:** The Citizen Financial Cyber Fraud Reporting System operates 24/7. "
            "Calling within the first 2-3 hours allows law enforcement to issue a **lien/freeze order** to recipient banks before the fraudster cashes out through mule rings.\n"
            "2. **Report at [cybercrime.gov.in](https://cybercrime.gov.in):** Lodge a formal incident report with transaction UTR numbers.\n"
            "3. **Contact your Bank:** Request immediate hotlisting/freeze of your UPI ID, debit card, and net banking.\n"
            "4. **Download Forensic Dossier:** Use TrustPay to generate a cryptographic **1930 Cyber-Cell PDF Dossier** as evidence for your bank's chargeback dispute."
        )

    # 2. Reverse QR Code Scam / OLX / Army buyer
    if any(k in msg for k in ["qr", "reverse qr", "olx", "army", "scan to receive", "receive money"]):
        return (
            "⚠️ **CRITICAL UPI RULE: Scanning a QR Code NEVER Credits Money!**\n\n"
            "- A UPI QR code contains `upi://pay?...` which is strictly an **outbound debit request**.\n"
            "- **You never need to enter your UPI PIN to receive money.** Entering your PIN only approves money leaving your account.\n"
            "- In OLX / Army officer scams, fraudsters pose as defense personnel, promise an advance, and send a QR code claiming 'Scan to get payment'. Scanning and entering your PIN will instantly transfer your funds to their mule account."
        )

    # 3. 1930 Helpline & Cyber Cell
    if any(k in msg for k in ["1930", "helpline", "ncrp", "cyber cell", "cyber crime portal"]):
        return (
            "📞 **About Helpline 1930 & National Cyber Crime Reporting Portal (NCRP):**\n\n"
            "- **Helpline 1930** is India's dedicated operational helpline for immediate financial cyber fraud intervention.\n"
            "- When an incident is reported, 1930 operators transmit instantaneous transaction freeze alerts to NPCI, participating banks, and wallet providers.\n"
            "- TrustPay generates the formal **1930 / NCRP formatted forensic dossier** containing extracted payee VPAs, SHAP risk scores, and cryptographic blockchain proof."
        )

    # 4. Blockchain & SHA-256 Verification
    if any(k in msg for k in ["blockchain", "sha-256", "tamper", "hash", "smart contract", "hardhat", "verify"]):
        return (
            "⛓️ **How TrustPay Uses Blockchain for Zero-Trust Verification:**\n\n"
            "- **Off-Chain Privacy:** Sensitive PII, full chat logs, and account details remain off-chain in SQLite to comply with data privacy standards.\n"
            "- **Deterministic Hashing:** A normalized canonical JSON representation of the incident report is hashed using **SHA-256**.\n"
            "- **On-Chain Immutability:** The resulting 32-byte digest is anchored to the `TrustPayLedger` smart contract (on Hardhat / Genesis Ledger).\n"
            "- **Tamper Detection:** If anyone modifies the database (e.g. altering the risk score from 90 to 10), the newly calculated hash will mismatch the on-chain hash, immediately triggering a red **TAMPERED RECORD** alert."
        )

    # 5. Remote App / AnyDesk / Screen Share
    if any(k in msg for k in ["anydesk", "teamviewer", "quicksupport", "screen share", "remote app", "apk", "kyc"]):
        return (
            "🛑 **Screen-Sharing & Malicious APK Warning:**\n\n"
            "- Legitimate banks or utility providers (BESCOM, SBI, HDFC, etc.) **NEVER** ask you to install AnyDesk, TeamViewer, RustDesk, or download `.apk` files via WhatsApp or SMS.\n"
            "- These tools allow attackers to view your screen, intercept 2FA SMS OTPs, and control your device remotely.\n"
            "- If you have installed one: **Turn off Mobile Data & Wi-Fi immediately**, uninstall the app, and change all banking passwords from a clean device."
        )

    # 6. Mule Ring / Fraud Ring Analysis
    if any(k in msg for k in ["mule", "fraud ring", "network", "cluster", "connected"]):
        return (
            "🕸️ **Mule Account Networks & Fraud Clusters:**\n\n"
            "- Cybercrime syndicates operate layered networks of compromised student/dormant accounts (mule accounts) to wash stolen UPI funds within minutes.\n"
            "- TrustPay uses **NetworkX graph entity-link analysis** on the Analyst Dashboard to connect cases sharing the same payee VPA, device fingerprint, or phone number, exposing coordinated fraud rings across multiple victims."
        )

    # 7. General Assistant Guidance
    return (
        f"🤖 **TrustPay AI Cyber-Safety Copilot:**\n\n"
        f"I analyzed your query: *\"{user_message}\"*\n\n"
        "Key Safety Principles for Digital Payments:\n"
        "• **UPI PIN is exclusively for authorizing debits.** You never need a PIN to receive payments, cashbacks, or refunds.\n"
        "• **Never scan a QR code sent by a buyer or caller.**\n"
        "• **Verify official bank handles:** Legitimate handles end in recognized extensions like `@oksbi`, `@icici`, `@hdfcbank`.\n"
        "• You can test suspicious messages using the scenario presets above or upload payment screenshots for automated OCR/QR payload scanning."
    )


def chat_assistant(user_message: str) -> str:
    """Main conversational entry point with intelligent fallback"""
    if not user_message:
        return "Please ask a question regarding payment safety, UPI fraud, 1930 reporting, or blockchain incident verification."

    # First attempt Gemini if key is present
    gemini_reply = query_gemini_api(user_message)
    if gemini_reply:
        return gemini_reply

    # Expert fallback
    return get_expert_ai_reply(user_message)
