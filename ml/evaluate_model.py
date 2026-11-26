"""
TrustPay Model Evaluation Script
Compares Logistic Regression, Random Forest, and Isolation Forest
Outputs Precision, Recall, F1-Score, and Confusion Matrix.
Course: 24CSE57 Societal Based Mini Project
"""

import os
import json
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report
)

from risk_model import generate_synthetic_dataset, FEATURE_COLUMNS, DATASET_PATH, MODEL_DIR


def evaluate_models():
    print("=" * 65)
    print("      TrustPay Payment Risk Investigation: Model Evaluation     ")
    print("=" * 65)

    if not os.path.exists(DATASET_PATH):
        df = generate_synthetic_dataset(num_samples=2500)
    else:
        df = pd.read_csv(DATASET_PATH)

    print(f"Dataset Size: {len(df)} transactions")
    print(f"Legitimate Transactions: {(df['is_fraud'] == 0).sum()} ({(df['is_fraud'] == 0).mean()*100:.1f}%)")
    print(f"Fraudulent Transactions: {(df['is_fraud'] == 1).sum()} ({(df['is_fraud'] == 1).mean()*100:.1f}%)\n")

    X = df[FEATURE_COLUMNS]
    y = df["is_fraud"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    results = {}

    # 1. Random Forest Classifier
    print(">>> 1. Training Random Forest Classifier...")
    rf = RandomForestClassifier(n_estimators=100, max_depth=10, min_samples_split=4, class_weight="balanced", random_state=42)
    rf.fit(X_train, y_train)
    y_pred_rf = rf.predict(X_test)
    cm_rf = confusion_matrix(y_test, y_pred_rf)

    results["Random Forest"] = {
        "accuracy": round(float(accuracy_score(y_test, y_pred_rf)), 4),
        "precision": round(float(precision_score(y_test, y_pred_rf)), 4),
        "recall": round(float(recall_score(y_test, y_pred_rf)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred_rf)), 4),
        "confusion_matrix": {
            "true_negatives": int(cm_rf[0][0]),
            "false_positives": int(cm_rf[0][1]),
            "false_negatives": int(cm_rf[1][0]),
            "true_positives": int(cm_rf[1][1])
        }
    }

    # 2. Logistic Regression Baseline
    print(">>> 2. Training Logistic Regression Baseline...")
    lr = LogisticRegression(max_iter=1000, random_state=42)
    lr.fit(X_train, y_train)
    y_pred_lr = lr.predict(X_test)
    cm_lr = confusion_matrix(y_test, y_pred_lr)

    results["Logistic Regression"] = {
        "accuracy": round(float(accuracy_score(y_test, y_pred_lr)), 4),
        "precision": round(float(precision_score(y_test, y_pred_lr)), 4),
        "recall": round(float(recall_score(y_test, y_pred_lr)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred_lr)), 4),
        "confusion_matrix": {
            "true_negatives": int(cm_lr[0][0]),
            "false_positives": int(cm_lr[0][1]),
            "false_negatives": int(cm_lr[1][0]),
            "true_positives": int(cm_lr[1][1])
        }
    }

    # 3. Isolation Forest (Unsupervised Anomaly Detection)
    print(">>> 3. Evaluating Isolation Forest (Anomaly Detection)...")
    iso = IsolationForest(contamination=0.25, random_state=42)
    iso.fit(X_train)
    # IsolationForest returns -1 for anomaly (fraud), 1 for normal
    y_pred_iso = iso.predict(X_test)
    y_pred_iso_binary = np.where(y_pred_iso == -1, 1, 0)
    cm_iso = confusion_matrix(y_test, y_pred_iso_binary)

    results["Isolation Forest"] = {
        "accuracy": round(float(accuracy_score(y_test, y_pred_iso_binary)), 4),
        "precision": round(float(precision_score(y_test, y_pred_iso_binary)), 4),
        "recall": round(float(recall_score(y_test, y_pred_iso_binary)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred_iso_binary)), 4),
        "confusion_matrix": {
            "true_negatives": int(cm_iso[0][0]),
            "false_positives": int(cm_iso[0][1]),
            "false_negatives": int(cm_iso[1][0]),
            "true_positives": int(cm_iso[1][1])
        }
    }

    # Feature Importance (Random Forest)
    feature_importances = dict(zip(FEATURE_COLUMNS, [round(float(v), 4) for v in rf.feature_importances_]))
    results["feature_importances"] = feature_importances

    # Print Summary Table
    print("\n" + "=" * 65)
    print(f"{'Model':<22} | {'Accuracy':<9} | {'Precision':<9} | {'Recall':<7} | {'F1-Score':<8}")
    print("-" * 65)
    for model_name, m in results.items():
        if model_name == "feature_importances":
            continue
        print(f"{model_name:<22} | {m['accuracy']*100:>7.2f}% | {m['precision']*100:>7.2f}% | {m['recall']*100:>5.2f}% | {m['f1_score']*100:>6.2f}%")
    print("=" * 65)

    print("\n>>> Random Forest Confusion Matrix:")
    cm = results["Random Forest"]["confusion_matrix"]
    print(f"  True Negatives  (Legitimate correctly identified): {cm['true_negatives']}")
    print(f"  False Positives (Legitimate flagged as fraud)   : {cm['false_positives']}")
    print(f"  False Negatives (Fraud missed by model)         : {cm['false_negatives']}")
    print(f"  True Positives  (Fraud correctly flagged)       : {cm['true_positives']}")

    output_path = os.path.join(MODEL_DIR, "evaluation_results.json")
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n[OK] Evaluation metrics saved to: {output_path}")

    return results


if __name__ == "__main__":
    evaluate_models()
