"""
TrustPay Payment Fraud Rules Engine
Pattern-matching heuristics for Indian & global digital payment fraud:
- UPI PIN to receive money deception
- Reverse QR code scan traps
- Electricity / KYC / Bank impersonation
- Remote access screen-sharing app requests (AnyDesk, TeamViewer)
- Artificial urgency coercion
"""

import re
from typing import Dict, List, Any


class RulesEngine:
    def __init__(self):
        # Rule definitions: (rule_id, weight, description, regex_patterns, severity)
        self.rules = [
            {
                "id": "RULE_UPI_PIN_RECEIVE",
                "weight": 55,
                "severity": "CRITICAL",
                "name": "UPI PIN to Receive Money Trap",
                "description": "Claims or instructs the user to enter UPI PIN to 'receive' funds or claim cashback.",
                "patterns": [
                    r"\b(enter|put|type|share)\s+(your\s+)?(upi\s+)?pin\b.*(receive|credit|accept|claim|get)",
                    r"\b(receive|credit|accept|claim|get)\b.*(enter|put|type)\s+(your\s+)?(upi\s+)?pin\b",
                    r"\bpin\s+enter\s+karo\s+(paise|money)\b",
                    r"\bpin\s+to\s+receive\b",
                    r"\bapprove\s+collect\s+request\b"
                ]
            },
            {
                "id": "RULE_QR_CODE_RECEIVE",
                "weight": 50,
                "severity": "CRITICAL",
                "name": "Reverse QR Code Trap",
                "description": "Instructs user to scan a QR code to 'receive' money (e.g. OLX buyer scam).",
                "patterns": [
                    r"\bscan\s+(this\s+)?(qr|code|qr-code)\s+to\s+(receive|get|credit|accept)\b",
                    r"\bscan\s+(karo|kijiye)\s+(paise|money)\s+(aayega|milenge)\b",
                    r"\bqr\s+(code\s+)?(for|to)\s+refund\b",
                    r"\bbarcode\s+to\s+(receive|get)\b"
                ]
            },
            {
                "id": "RULE_IMPERSONATION_UTILITY_KYC",
                "weight": 40,
                "severity": "HIGH",
                "name": "Utility / KYC / Bank Impersonation",
                "description": "Posing as an electricity board (BESCOM/MSEDCL), telecom provider, or bank officer.",
                "patterns": [
                    r"\b(electricity|power|bescom|msedcl|tneb|dhbvn|torrent)\b.*(disconnect|cut off|bill due|tonight)",
                    r"\b(bank\s+account|debit\s+card|pan\s+card|kyc)\b.*(blocked|suspended|expire|update\s+immediately)",
                    r"\byour\s+sbi\b.*(blocked|yono|suspended)",
                    r"\bcredit\s+card\s+reward\s+points\s+expir\b"
                ]
            },
            {
                "id": "RULE_REMOTE_ACCESS_APP",
                "weight": 45,
                "severity": "CRITICAL",
                "name": "Remote Screen Access Request",
                "description": "Instructs user to download remote desktop apps that grant attackers full screen control.",
                "patterns": [
                    r"\b(anydesk|teamviewer|rustdesk|quicksupport|zoho\s+assist|screenshare|screen\s+share)\b",
                    r"\bdownload\s+(the\s+)?(support\s+app|\.apk|app\s+from\s+link)\b"
                ]
            },
            {
                "id": "RULE_URGENCY_COERCION",
                "weight": 30,
                "severity": "HIGH",
                "name": "Artificial Urgency & Coercion",
                "description": "Imposes severe time pressure (e.g., within 10-15 minutes or tonight) to induce panic.",
                "patterns": [
                    r"\bwithin\s+(\d+|few|10|15|30)\s+(minutes|mins|hours)\b",
                    r"\bimmediately\s+or\s+your\b",
                    r"\baction\s+required\s+within\b",
                    r"\btonight\s+at\s+(9|10|8|11)\b"
                ]
            },
            {
                "id": "RULE_LOTTERY_REFUND_SCAM",
                "weight": 35,
                "severity": "HIGH",
                "name": "Fake Prize, Lottery, or Tax Refund",
                "description": "Lures user with unexpected prizes, KBC lotteries, part-time jobs, or fake government refunds.",
                "patterns": [
                    r"\b(congratulations|won|lottery|kbc|lucky\s+draw|scratch\s+card)\b.*(prize|cash|lakh|crore)",
                    r"\b(tax\s+refund|income\s+tax\s+refund|it\s+department)\b.*(approved|click\s+here)",
                    r"\bpart[- ]time\s+job\b.*(earn\s+daily|telegram|youtube\s+like)"
                ]
            },
            {
                "id": "RULE_SUSPICIOUS_LINKS",
                "weight": 25,
                "severity": "MEDIUM",
                "name": "Suspicious Link / Shortener Detected",
                "description": "Shortened or non-official domain URL present in the message.",
                "patterns": [
                    r"\b(bit\.ly|tinyurl\.com|t\.co|is\.gd|cutt\.ly|ngrok|rb\.gy)\b",
                    r"https?://[a-zA-Z0-9.-]+\.apk\b"
                ]
            }
        ]

    def evaluate_message(self, text: str) -> Dict[str, Any]:
        """
        Evaluates a raw message or description against all fraud rules.
        Returns a composite rule score (0-100), triggered rules list, and extracted entities.
        """
        text_lower = text.lower()
        triggered_rules = []
        total_weight = 0

        for rule in self.rules:
            matched = False
            for pat in rule["patterns"]:
                if re.search(pat, text_lower, re.IGNORECASE):
                    matched = True
                    break
            if matched:
                triggered_rules.append({
                    "id": rule["id"],
                    "name": rule["name"],
                    "severity": rule["severity"],
                    "description": rule["description"],
                    "weight": rule["weight"]
                })
                total_weight += rule["weight"]

        # Cap rule score to 100
        rule_score = min(100, total_weight)

        # Entity extraction
        extracted_amount = self._extract_amount(text)
        extracted_vpa = self._extract_vpa(text)
        urgency_level = 2 if rule_score > 60 else (1 if rule_score > 25 else 0)

        return {
            "rule_score": rule_score,
            "triggered_rules": triggered_rules,
            "extracted_amount": extracted_amount,
            "extracted_vpa": extracted_vpa,
            "urgency_level": urgency_level,
            "has_upi_pin_trap": any(r["id"] == "RULE_UPI_PIN_RECEIVE" for r in triggered_rules),
            "has_qr_trap": any(r["id"] == "RULE_QR_CODE_RECEIVE" for r in triggered_rules),
            "has_remote_app": any(r["id"] == "RULE_REMOTE_ACCESS_APP" for r in triggered_rules)
        }

    def _extract_amount(self, text: str) -> float:
        # Match ₹25,000, Rs. 25000, Rs 500, INR 12000, etc.
        patterns = [
            r"(?:₹|rs\.?|inr)\s*([0-9,]+(?:\.[0-9]{2})?)",
            r"([0-9,]+(?:\.[0-9]{2})?)\s*(?:rupees|rs|inr)"
        ]
        for p in patterns:
            match = re.search(p, text, re.IGNORECASE)
            if match:
                raw_num = match.group(1).replace(",", "")
                try:
                    return float(raw_num)
                except ValueError:
                    pass
        return 0.0

    def _extract_vpa(self, text: str) -> str:
        # Match UPI ID: name@okhdfcbank, user@paytm, etc.
        match = re.search(r"([a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64})", text)
        if match:
            return match.group(1).lower()
        return "unspecified@upi"


_rules_instance = None

def get_rules_engine() -> RulesEngine:
    global _rules_instance
    if _rules_instance is None:
        _rules_instance = RulesEngine()
    return _rules_instance
