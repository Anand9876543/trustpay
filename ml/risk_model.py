"""
TrustPay Risk Scoring Machine Learning Model
Uses Random Forest and rule-heuristic integration to predict transaction fraud probability.
"""

import os
import json
import pickle
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

MODEL_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(os.path.dirname(MODEL_DIR), "data")
MODEL_PATH = os.path.join(MODEL_DIR, "trustpay_rf_model.pkl")
DATASET_PATH = os.path.join(DATA_DIR, "synthetic_transactions.csv")
WRITABLE_MODEL_PATH = "/tmp/trustpay_rf_model.pkl" if os.environ.get("VERCEL") else MODEL_PATH
WRITABLE_DATASET_PATH = "/tmp/synthetic_transactions.csv" if os.environ.get("VERCEL") else DATASET_PATH

FEATURE_COLUMNS = [
    "amount",
    "velocity_1h",
    "velocity_24h",
    "is_new_device",
    "is_new_beneficiary",
    "location_mismatch",
    "odd_hour_transaction",
    "rule_flag_score",
    "urgency_level"
]

FEATURE_DISPLAY_NAMES = {
    "amount": "Transaction Amount",
    "velocity_1h": "1-Hour Burst Velocity",
    "velocity_24h": "24-Hour Velocity Volume",
    "is_new_device": "Unrecognized Device Fingerprint",
    "is_new_beneficiary": "New / First-Time Beneficiary",
    "location_mismatch": "Geographic / IP Anomaly",
    "odd_hour_transaction": "Late Night / Odd Hour Activity",
    "rule_flag_score": "Scam Heuristic Triggers",
    "urgency_level": "Artificial Urgency & Coercion"
}


def generate_synthetic_dataset(num_samples: int = 2500) -> pd.DataFrame:
    """
    Generate realistic synthetic payment transactions reflecting Indian & global digital payment fraud:
    - Legitimate everyday transactions (groceries, recharges, peer payments)
    - UPI PIN / QR code traps ('scan QR to receive money')
    - Urgency / KYC / Electricity bill impersonation
    - Account takeover / sudden velocity spikes
    """
    np.random.seed(42)
    os.makedirs(DATA_DIR, exist_ok=True)

    data = []
    # 75% legitimate, 25% fraudulent (realistic distribution with class imbalance)
    num_fraud = int(num_samples * 0.25)
    num_legit = num_samples - num_fraud

    # Legitimate Transactions
    for _ in range(num_legit):
        amount = round(float(np.random.exponential(scale=1200) + 50), 2)
        if amount > 50000:
            amount = round(float(np.random.uniform(500, 15000)), 2)
        velocity_1h = int(np.random.poisson(lam=0.4))
        velocity_24h = int(velocity_1h + np.random.poisson(lam=1.8))
        is_new_device = 1 if np.random.rand() < 0.08 else 0
        is_new_beneficiary = 1 if np.random.rand() < 0.20 else 0
        location_mismatch = 1 if np.random.rand() < 0.05 else 0
        odd_hour = 1 if np.random.rand() < 0.09 else 0
        rule_score = round(float(np.random.beta(1, 10) * 20), 1)
        urgency = 1 if np.random.rand() < 0.05 else 0

        data.append({
            "amount": amount,
            "velocity_1h": velocity_1h,
            "velocity_24h": velocity_24h,
            "is_new_device": is_new_device,
            "is_new_beneficiary": is_new_beneficiary,
            "location_mismatch": location_mismatch,
            "odd_hour_transaction": odd_hour,
            "rule_flag_score": rule_score,
            "urgency_level": urgency,
            "is_fraud": 0
        })

    # Fraudulent Transactions
    for _ in range(num_fraud):
        # Fraud often has higher amounts, high urgency, or new beneficiaries/devices
        fraud_type = np.random.choice(["qr_trap", "urgent_kyc", "velocity_drain", "takeover"])
        
        if fraud_type == "qr_trap":
            amount = round(float(np.random.uniform(5000, 45000)), 2)
            velocity_1h = int(np.random.poisson(lam=1.5))
            velocity_24h = int(velocity_1h + np.random.poisson(lam=3))
            is_new_device = 1 if np.random.rand() < 0.40 else 0
            is_new_beneficiary = 1
            location_mismatch = 1 if np.random.rand() < 0.50 else 0
            odd_hour = 0
            rule_score = round(float(np.random.uniform(70, 100)), 1)
            urgency = np.random.choice([1, 2])
        elif fraud_type == "urgent_kyc":
            amount = round(float(np.random.uniform(10000, 95000)), 2)
            velocity_1h = int(np.random.poisson(lam=2.0))
            velocity_24h = int(velocity_1h + np.random.poisson(lam=4))
            is_new_device = 1 if np.random.rand() < 0.60 else 0
            is_new_beneficiary = 1
            location_mismatch = 1 if np.random.rand() < 0.70 else 0
            odd_hour = 1 if np.random.rand() < 0.35 else 0
            rule_score = round(float(np.random.uniform(80, 100)), 1)
            urgency = 2
        elif fraud_type == "velocity_drain":
            amount = round(float(np.random.uniform(15000, 80000)), 2)
            velocity_1h = int(np.random.uniform(4, 12))
            velocity_24h = int(velocity_1h + np.random.uniform(5, 20))
            is_new_device = 1 if np.random.rand() < 0.75 else 0
            is_new_beneficiary = 1
            location_mismatch = 1 if np.random.rand() < 0.65 else 0
            odd_hour = 1 if np.random.rand() < 0.50 else 0
            rule_score = round(float(np.random.uniform(50, 90)), 1)
            urgency = 1
        else: # takeover
            amount = round(float(np.random.uniform(25000, 120000)), 2)
            velocity_1h = int(np.random.uniform(3, 8))
            velocity_24h = int(velocity_1h + np.random.uniform(3, 10))
            is_new_device = 1
            is_new_beneficiary = 1
            location_mismatch = 1
            odd_hour = 1 if np.random.rand() < 0.60 else 0
            rule_score = round(float(np.random.uniform(60, 95)), 1)
            urgency = np.random.choice([1, 2])

        data.append({
            "amount": amount,
            "velocity_1h": velocity_1h,
            "velocity_24h": velocity_24h,
            "is_new_device": is_new_device,
            "is_new_beneficiary": is_new_beneficiary,
            "location_mismatch": location_mismatch,
            "odd_hour_transaction": odd_hour,
            "rule_flag_score": rule_score,
            "urgency_level": urgency,
            "is_fraud": 1
        })

    df = pd.DataFrame(data).sample(frac=1.0, random_state=42).reset_index(drop=True)
    try:
        os.makedirs(os.path.dirname(WRITABLE_DATASET_PATH), exist_ok=True)
        df.to_csv(WRITABLE_DATASET_PATH, index=False)
        print(f"Generated synthetic dataset with {len(df)} records saved to {WRITABLE_DATASET_PATH}")
    except OSError as e:
        print(f"Warning: Could not persist synthetic dataset to disk ({e}); continuing in memory.")
    return df


class TrustPayRiskModel:
    def __init__(self):
        self.model = None
        self.explainer = None
        self.feature_columns = FEATURE_COLUMNS
        self._load_or_train()

    def _load_or_train(self):
        for candidate in dict.fromkeys([WRITABLE_MODEL_PATH, MODEL_PATH]):
            if os.path.exists(candidate):
                try:
                    with open(candidate, "rb") as f:
                        self.model = pickle.load(f)
                    return
                except Exception as e:
                    print(f"Warning: Failed to load existing model from {candidate}: {e}. Retraining...")

        self.train()

    def train(self):
        if not os.path.exists(DATASET_PATH):
            df = generate_synthetic_dataset()
        else:
            df = pd.read_csv(DATASET_PATH)

        X = df[self.feature_columns]
        y = df["is_fraud"]

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )

        clf = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            min_samples_split=4,
            class_weight="balanced",
            random_state=42
        )
        clf.fit(X_train, y_train)

        y_pred = clf.predict(X_test)
        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred)
        rec = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)

        print("\n--- Model Training Completed ---")
        print(f"Accuracy : {acc * 100:.2f}%")
        print(f"Precision: {prec * 100:.2f}%")
        print(f"Recall   : {rec * 100:.2f}%")
        print(f"F1-Score : {f1 * 100:.2f}%")

        try:
            os.makedirs(os.path.dirname(WRITABLE_MODEL_PATH), exist_ok=True)
            with open(WRITABLE_MODEL_PATH, "wb") as f:
                pickle.dump(clf, f)
        except OSError as e:
            print(f"Warning: Could not write pickled model ({e}); keeping model in memory.")

        self.model = clf
        return {"accuracy": acc, "precision": prec, "recall": rec, "f1": f1}

    def predict_risk(self, features: dict) -> dict:
        """
        Accepts a dict of features, applies ML scoring + rule heuristics,
        and returns risk score (0-100), category, and key driver explanations.
        """
        row = [
            float(features.get("amount", 1000.0)),
            int(features.get("velocity_1h", 0)),
            int(features.get("velocity_24h", 0)),
            int(features.get("is_new_device", 0)),
            int(features.get("is_new_beneficiary", 0)),
            int(features.get("location_mismatch", 0)),
            int(features.get("odd_hour_transaction", 0)),
            float(features.get("rule_flag_score", 0.0)),
            int(features.get("urgency_level", 0))
        ]

        df_input = pd.DataFrame([row], columns=self.feature_columns)
        prob_fraud = float(self.model.predict_proba(df_input)[0][1])

        # Composite score blending ML probability (70%) and rule flag score (30%)
        rule_score = float(features.get("rule_flag_score", 0.0))
        raw_score = (prob_fraud * 75.0) + (rule_score * 0.25)
        risk_score = int(min(100, max(0, round(raw_score))))

        # Determine Category
        if risk_score >= 80:
            risk_category = "CRITICAL"
        elif risk_score >= 55:
            risk_category = "HIGH"
        elif risk_score >= 30:
            risk_category = "MEDIUM"
        else:
            risk_category = "LOW"

        # Explainable factors
        factors = []
        if features.get("rule_flag_score", 0) >= 50:
            factors.append({
                "factor": "Scam Keyword / Heuristic Trigger",
                "impact": "CRITICAL",
                "detail": "Message contains known fraud tactics (e.g. UPI PIN to receive money, fake QR code, fake lottery/refund)."
            })
        if features.get("urgency_level", 0) >= 2:
            factors.append({
                "factor": "Artificial Urgency & Coercion",
                "impact": "HIGH",
                "detail": "Demands immediate payment or threatens immediate account/electricity suspension."
            })
        if features.get("is_new_beneficiary", 0) == 1:
            factors.append({
                "factor": "Unrecognized / First-Time Beneficiary",
                "impact": "MEDIUM",
                "detail": "Beneficiary VPA/Account has no transaction history with this user."
            })
        if features.get("is_new_device", 0) == 1:
            factors.append({
                "factor": "Untrusted / New Device",
                "impact": "MEDIUM",
                "detail": "Transaction initiated or requested from an unverified device signature."
            })
        if features.get("location_mismatch", 0) == 1:
            factors.append({
                "factor": "Geographic / IP Anomaly",
                "impact": "MEDIUM",
                "detail": "Request originates from an IP or location >200km from primary home circle."
            })
        if float(features.get("amount", 0)) > 20000:
            factors.append({
                "factor": "High Value Transaction",
                "impact": "MEDIUM",
                "detail": f"Amount (₹{features.get('amount'):,.2f}) significantly exceeds user median transfer size."
            })
        if int(features.get("velocity_1h", 0)) >= 3:
            factors.append({
                "factor": "Burst Velocity",
                "impact": "HIGH",
                "detail": f"{features.get('velocity_1h')} rapid transactions attempted within the last hour."
            })

        if not factors:
            factors.append({
                "factor": "Standard Behaviour",
                "impact": "LOW",
                "detail": "Transaction parameters conform to typical legitimate activity patterns."
            })

        # Calculate per-case Explainable AI (XAI) breakdown
        xai_breakdown = self.explain_prediction(features)

        return {
            "risk_score": risk_score,
            "risk_probability": round(prob_fraud, 4),
            "risk_category": risk_category,
            "contributing_factors": factors,
            "xai_breakdown": xai_breakdown
        }

    def explain_prediction(self, features: dict) -> list:
        """
        Calculates per-case feature contributions using shap.TreeExplainer
        with a deterministic baseline-deviation fallback.
        Returns the top 4 contributing features with signed impact values.
        """
        row = [
            float(features.get("amount", 1000.0)),
            int(features.get("velocity_1h", 0)),
            int(features.get("velocity_24h", 0)),
            int(features.get("is_new_device", 0)),
            int(features.get("is_new_beneficiary", 0)),
            int(features.get("location_mismatch", 0)),
            int(features.get("odd_hour_transaction", 0)),
            float(features.get("rule_flag_score", 0.0)),
            int(features.get("urgency_level", 0))
        ]

        df_input = pd.DataFrame([row], columns=self.feature_columns)
        shap_values_fraud = None

        # Method 1: SHAP TreeExplainer
        try:
            if self.explainer is None:
                import shap
                self.explainer = shap.TreeExplainer(self.model)

            vals = self.explainer.shap_values(df_input)
            if hasattr(vals, "ndim") and vals.ndim == 3:
                shap_values_fraud = vals[0, :, 1]
            elif isinstance(vals, list) and len(vals) > 1:
                shap_values_fraud = vals[1][0]
            elif hasattr(vals, "shape") and len(vals.shape) == 2:
                shap_values_fraud = vals[0]
        except Exception as e:
            # Safe fallback if SHAP fails or throws in certain environments
            shap_values_fraud = None

        # Method 2: Fallback feature-deviation contribution
        if shap_values_fraud is None:
            baselines = {
                "amount": 1200.0,
                "velocity_1h": 0.0,
                "velocity_24h": 2.0,
                "is_new_device": 0.0,
                "is_new_beneficiary": 0.0,
                "location_mismatch": 0.0,
                "odd_hour_transaction": 0.0,
                "rule_flag_score": 10.0,
                "urgency_level": 0.0
            }
            importances = getattr(
                self.model, "feature_importances_",
                [1.0 / len(self.feature_columns)] * len(self.feature_columns)
            )

            fallback_vals = []
            for i, col in enumerate(self.feature_columns):
                val = float(row[i])
                base = baselines.get(col, 0.0)
                imp = float(importances[i])
                diff = val - base
                if col == "amount":
                    diff = max(-1.0, min(1.0, (val - base) / 30000.0))
                elif col == "rule_flag_score":
                    diff = (val - base) / 100.0
                elif col in ["urgency_level", "velocity_1h"]:
                    diff = diff / 2.0
                fallback_vals.append(diff * imp)
            shap_values_fraud = fallback_vals

        # Format top 4 contributing features
        breakdown = []
        for i, col in enumerate(self.feature_columns):
            impact = float(shap_values_fraud[i])
            val = float(row[i])
            direction = "increases_risk" if impact > 0 else "reduces_risk"
            breakdown.append({
                "feature": col,
                "display_name": FEATURE_DISPLAY_NAMES.get(col, col),
                "impact": round(impact, 4),
                "direction": direction,
                "feature_value": val
            })

        # Sort by absolute magnitude of impact descending, take top 4
        breakdown.sort(key=lambda x: abs(x["impact"]), reverse=True)
        return breakdown[:4]


# Global model singleton
_model_instance = None

def get_risk_model() -> TrustPayRiskModel:
    global _model_instance
    if _model_instance is None:
        _model_instance = TrustPayRiskModel()
    return _model_instance


if __name__ == "__main__":
    model = get_risk_model()
    sample_scam = {
        "amount": 25000,
        "velocity_1h": 2,
        "velocity_24h": 4,
        "is_new_device": 1,
        "is_new_beneficiary": 1,
        "location_mismatch": 1,
        "odd_hour_transaction": 0,
        "rule_flag_score": 90,
        "urgency_level": 2
    }
    result = model.predict_risk(sample_scam)
    print("\nSample Scam Evaluation:")
    print(json.dumps(result, indent=2))
