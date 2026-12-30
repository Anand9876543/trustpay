"""
TrustPay Gemini & Cyber-Security AI Assistant
Provides real-time conversational assistance regarding payment fraud,
UPI security, Helpline 1930 freezing protocols, and blockchain cryptographic verification.
Supports Google Gemini API via official SDK if GEMINI_API_KEY is configured,
with an expanded, context-aware cybersecurity intelligence fallback.
"""

import os
from typing import Optional, List, Dict

SYSTEM_INSTRUCTION = (
    "You are TrustPay AI, an expert Indian & global digital payment cybersecurity copilot. "
    "You help users investigate suspicious UPI requests, Reverse QR scams, phishing links, "
    "utility/KYC impersonation, AnyDesk/TeamViewer APK scams, Helpline 1930 / NCRP cyber-cell "
    "reporting, Random Forest + XAI risk scoring, and SHA-256 / Hardhat blockchain verification. "
    "Be concise, practical, accurate, and tailored to the user's exact question."
)


def query_gemini_api(prompt: str, history: Optional[List[Dict[str, str]]] = None) -> Optional[str]:
    """Attempts to call Google Gemini API if GEMINI_API_KEY is available."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "your_gemini_api_key_here":
        return None

    context_lines = []
    if history:
        for turn in history[-6:]:
            role = "User" if turn.get("role") == "user" else "Assistant"
            text = (turn.get("text") or "").strip()
            if text:
                context_lines.append(f"{role}: {text}")
    context_lines.append(f"User: {prompt}")
    full_prompt = f"{SYSTEM_INSTRUCTION}\n\n" + "\n".join(context_lines)

    try:
        from google import genai
        client = genai.Client(api_key=api_key)
        for model_name in (
            "gemini-3.8-flash",
            "gemini-flash-latest",
            "gemini-3.1-flash-lite",
            "gemini-flash-lite-latest",
        ):
            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=full_prompt,
                )
                if response and response.text:
                    return response.text.strip()
            except Exception as model_err:
                print(f"[Gemini Assistant] {model_name} failed: {model_err}")
    except Exception as e:
        print(f"[Gemini Assistant] google-genai init failed: {e}")

    return None


def get_expert_ai_reply(user_message: str) -> str:
    """
    Context-aware cybersecurity intelligence fallback when GEMINI_API_KEY is not configured.
    """
    msg = user_message.lower().strip()

    # 1. Greetings / Capabilities
    if msg in {"hi", "hello", "hey", "hii", "namaste"} or any(
        k in msg for k in ["who are you", "what can you do", "help me", "how can you help"]
    ):
        return (
            "👋 **Hello! I'm TrustPay AI Cyber-Safety Copilot.**\n\n"
            "You can ask me about:\n"
            "• **Suspicious UPI / QR requests** (e.g., Reverse QR / OLX buyer scams)\n"
            "• **Emergency steps if money was debited** (Helpline **1930** & Golden Hour freeze)\n"
            "• **Fake SMS links, OTP calls, or AnyDesk/APK scams**\n"
            "• **How TrustPay works** (ML Random Forest, XAI breakdown, Mule Network Graph, SHA-256 Blockchain audit)"
        )

    # 2. Money debited / Golden Hour / Emergency Action
    if any(k in msg for k in ["debited", "lost money", "scammed", "money deducted", "cheated", "freeze", "golden hour", "recover money", "stolen"]):
        return (
            "🚨 **URGENT EMERGENCY ACTION (GOLDEN HOUR PROTOCOL):**\n\n"
            "1. **Call 1930 immediately:** India's Citizen Financial Cyber Fraud Reporting System operates 24/7. "
            "Reporting within the first 2–3 hours allows law enforcement to issue a **lien/freeze order** before funds are cashed out.\n"
            "2. **Report at [cybercrime.gov.in](https://cybercrime.gov.in):** Submit the transaction UTR/reference number, date, and amount.\n"
            "3. **Freeze your account/UPI:** Call your bank's fraud desk to hotlist your UPI ID, debit card, and net banking.\n"
            "4. **Export 1930 PDF Dossier:** Download the cryptographic PDF dossier from your TrustPay verdict to attach as structured evidence."
        )

    # 3. Reverse QR Code Scam / OLX / Army buyer
    if any(k in msg for k in ["qr", "reverse qr", "olx", "army", "scan to receive", "receive money", "upi pin"]):
        return (
            "⚠️ **CRITICAL UPI RULE: Scanning a QR Code NEVER Credits Money!**\n\n"
            "• A UPI QR code encodes `upi://pay?...`, which is strictly an **outbound debit request**.\n"
            "• **You never enter your UPI PIN to receive money.** Entering your PIN only authorizes money leaving your account.\n"
            "• In OLX / Army impersonation scams, fraudsters send a QR claiming 'Scan to get advance'. Always reject and report the VPA."
        )

    # 4. 1930 Helpline & Cyber Cell / Dossier
    if any(k in msg for k in ["1930", "helpline", "ncrp", "cyber cell", "cyber crime", "dossier", "pdf"]):
        return (
            "📞 **Helpline 1930, NCRP & Forensic PDF Dossier:**\n\n"
            "• **Helpline 1930** connects directly to the National Cyber Crime Reporting Portal (**NCRP**) to trigger real-time NPCI/bank lien freezes.\n"
            "• TrustPay generates an automated **1930 Cyber-Cell Forensic PDF Dossier** containing the Case ID, extracted payee VPA, ML risk score, XAI factors, SHA-256 `reportHash`, and a scannable `/verify/<case_id>` QR code."
        )

    # 5. VPA / UPI ID check (check before blockchain 'verify')
    if any(k in msg for k in ["vpa", "upi id", "@", "handle", "merchant"]):
        return (
            "🔍 **How to Verify a UPI ID / VPA:**\n\n"
            "• Official bank/merchant handles use verified suffixes like `@oksbi`, `@okicici`, `@okhdfcbank`, `@ybl`, `@ibl`, `@paytm`.\n"
            "• Watch out for deceptive names like `army.refund@ybl` or `kyc.helpdesk@axl` pretending to be officials.\n"
            "• Paste the message or VPA into TrustPay's investigation form to check its risk profile and cross-case links."
        )

    # 6. Blockchain & SHA-256 Verification
    if any(k in msg for k in ["blockchain", "sha-256", "sha256", "tamper", "hash", "smart contract", "hardhat", "verify", "ledger"]):
        return (
            "⛓️ **How TrustPay Uses Blockchain for Tamper-Proof Audits:**\n\n"
            "• **Off-Chain Privacy:** Full messages and PII stay off-chain in SQLite.\n"
            "• **SHA-256 Anchoring:** A canonical JSON digest of the incident report is hashed with **SHA-256** and stored on `TrustPayLedger.sol` (Hardhat or Cryptographic Fallback Ledger).\n"
            "• **Tamper Detection:** Changing even 1 character in SQLite changes the recalculated hash, immediately flagging a **TAMPERED RECORD** mismatch on the Analyst Dashboard."
        )

    # 7. Remote App / AnyDesk / Screen Share / KYC
    if any(k in msg for k in ["anydesk", "teamviewer", "quicksupport", "rustdesk", "screen share", "remote app", "apk", "kyc", "electricity", "bescom"]):
        return (
            "🛑 **Remote-Access & Impersonation Scam Warning:**\n\n"
            "• Banks, electricity boards (BESCOM/MSEDCL), and telecom companies **NEVER** ask you to install AnyDesk, TeamViewer, QuickSupport, or `.apk` files.\n"
            "• These apps let attackers watch your screen and steal OTPs.\n"
            "• If already installed: **disconnect Wi-Fi & mobile data immediately**, uninstall the app, and change banking PINs from another device."
        )

    # 8. Phishing Links / SMS / OTP / Calls
    if any(k in msg for k in ["link", "url", "phishing", "sms", "otp", "cvv", "call", "lottery", "prize", "refund", "job"]):
        return (
            "🎣 **Phishing Links, Fake Calls & OTP Safety:**\n\n"
            "• **Never click shortened or lookalike links** (`bit.ly`, `sbi-kyc-update.xyz`, etc.) in SMS/WhatsApp.\n"
            "• **No bank or government officer ever asks for OTP, CVV, or UPI PIN** over call or screen-share.\n"
            "• Paste the exact suspicious message or upload a screenshot into TrustPay's **Investigate** box above for an automated ML + Rules risk breakdown."
        )

    # 9. Machine Learning / XAI / How TrustPay Works / Dataset
    if any(k in msg for k in ["ml", "machine learning", "random forest", "shap", "xai", "dataset", "how does trustpay", "accuracy", "score"]):
        return (
            "🧠 **TrustPay AI & Machine Learning Pipeline:**\n\n"
            "• **Rules Engine + Agent:** Extracts payee VPA, amount, urgency, and asks targeted follow-up questions.\n"
            "• **Random Forest Risk Model:** Evaluates 9 behavioral & heuristic features (amount, 1h/24h velocity, new device/beneficiary, rule score, urgency) trained on 2,500 synthetic Indian payment scenarios.\n"
            "• **Per-Case XAI:** Explains *why* a case was scored high or low using SHAP / feature-deviation contributions."
        )

    # 10. Mule Ring / Fraud Ring Analysis
    if any(k in msg for k in ["mule", "fraud ring", "network", "cluster", "connected", "graph"]):
        return (
            "🕸️ **Mule Account Networks & Fraud Clusters:**\n\n"
            "• Fraud syndicates route stolen UPI funds through layered **mule accounts** within minutes.\n"
            "• TrustPay's **NetworkX Fraud Graph** on the Analyst Dashboard links separate cases sharing the same VPA, device fingerprint, or contact handle to expose coordinated scam rings."
        )

    # 11. Query-specific fallback (indicates live Gemini key isn't active yet)
    return (
        f"🤖 **TrustPay Offline Copilot** *(live Gemini API key not detected in `.env`)*\n\n"
        f"You asked: *\"{user_message}\"*\n\n"
        "• I'm currently running in **local rule-guided mode**. For free-form AI answers to any general question, add your `GEMINI_API_KEY` to `.env` and restart the server.\n"
        "• Meanwhile, try asking specifically about **Reverse QR scams**, **1930 freezing**, **AnyDesk/APK fraud**, **phishing links**, **ML/XAI scoring**, or **Blockchain verification**."
    )


def chat_assistant(user_message: str, history: Optional[List[Dict[str, str]]] = None) -> str:
    """Main conversational entry point with live Gemini + intelligent fallback."""
    if not user_message:
        return "Please ask a question regarding payment safety, UPI fraud, 1930 reporting, or blockchain incident verification."

    gemini_reply = query_gemini_api(user_message, history=history)
    if gemini_reply:
        return gemini_reply

    return get_expert_ai_reply(user_message)
