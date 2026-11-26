"""
TrustPay History Lookup Tool
Queries user transaction history, known device fingerprinting, and community blacklist databases.
Invoked by the Agentic AI Assistant during risk investigation.
"""

from typing import Dict, Any


class HistoryLookupTool:
    def __init__(self):
        # Known fraudulent VPAs reported in past phishing campaigns
        self.flagged_blacklist = {
            "olx.armyofficer99@upi": {"reports": 42, "category": "Fake Army Buyer Scam"},
            "bescom.billupdate.dept@paytm": {"reports": 118, "category": "Electricity Bill Impersonation"},
            "sbi.rewards.redemption@icici": {"reports": 89, "category": "Credit Card Reward Point Scam"},
            "refund.irctc.portal@upi": {"reports": 35, "category": "Fake Railway Ticket Refund"},
            "customs.duty.clearance@axisbank": {"reports": 64, "category": "Fake Parcel / FedEx Scam"}
        }

        # Whitelisted trusted entities
        self.trusted_whitelist = {
            "electricity.bescom@karnataka": "Official BESCOM Utility Portal",
            "irctc.official@sbi": "Official IRCTC Booking",
            "swiggy.order@icici": "Swiggy Payments",
            "zomato.food@hdfcbank": "Zomato Online"
        }

    def check_beneficiary(self, vpa: str) -> Dict[str, Any]:
        """
        Tool: Checks if a VPA or payee handle is blacklisted, whitelisted, or new.
        """
        vpa_clean = vpa.strip().lower()
        if vpa_clean in self.flagged_blacklist:
            info = self.flagged_blacklist[vpa_clean]
            return {
                "status": "FLAGGED_FRAUDULENT",
                "risk_adjustment": 45,
                "detail": f"VPA '{vpa_clean}' is listed in Cybercrime Reports with {info['reports']} user complaints ({info['category']})."
            }
        elif vpa_clean in self.trusted_whitelist:
            return {
                "status": "VERIFIED_LEGITIMATE",
                "risk_adjustment": -30,
                "detail": f"VPA '{vpa_clean}' belongs to verified registered entity: {self.trusted_whitelist[vpa_clean]}."
            }
        else:
            return {
                "status": "NEW_UNVERIFIED_BENEFICIARY",
                "risk_adjustment": 15,
                "detail": f"VPA '{vpa_clean}' has no prior transaction history with the user."
            }

    def get_user_profile(self, user_id: str = "USR_DEFAULT") -> Dict[str, Any]:
        """
        Tool: Retrieves the user's historical payment profile.
        """
        return {
            "user_id": user_id,
            "registered_city": "Bengaluru, Karnataka",
            "median_transaction_amount": 1500.0,
            "max_daily_average": 8000.0,
            "trusted_devices": ["DEV_SM_S928B_BENGALURU", "DEV_MACBOOK_PRO_M3"],
            "velocity_last_hour": 1,
            "velocity_last_24h": 3
        }


_history_instance = None

def get_history_lookup() -> HistoryLookupTool:
    global _history_instance
    if _history_instance is None:
        _history_instance = HistoryLookupTool()
    return _history_instance
