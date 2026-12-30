"""
TrustPay Cyber-Cell Forensic Dossier Generator
Generates formal NCRP / Helpline 1930 compliant incident reports in PDF format.
Includes off-chain case telemetry, Explainable AI (XAI) breakdown,
SHA-256 report hash, on-chain transaction receipt, and an embedded verification QR code.
Features robust Unicode text sanitization (converting '₹' to 'INR ') and safe font fallbacks.
"""

import os
import io
import sys
import tempfile
import unicodedata
from typing import Optional
from fpdf import FPDF
from fpdf.enums import XPos, YPos
import qrcode

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from core.db import get_case


def sanitize_pdf_text(text: Optional[str]) -> str:
    """
    Sanitizes arbitrary text before rendering in FPDF to eliminate font encoding crashes:
    - Converts Indian Rupee symbol '₹' (\u20b9) to 'INR '
    - Replaces typographic smart quotes, em-dashes, and bullets with Latin-1 equivalents
    - Gracefully strips or normalizes any out-of-range Unicode glyphs
    """
    if text is None:
        return ""
    text = str(text)

    # 1. Currency conversions
    text = text.replace("\u20b9", "INR ").replace("₹", "INR ")
    text = text.replace("€", "EUR ").replace("£", "GBP ").replace("¥", "JPY ")

    # 2. Typographic punctuation replacements
    text = text.replace("\u201c", '"').replace("\u201d", '"')
    text = text.replace("\u2018", "'").replace("\u2019", "'")
    text = text.replace("\u2014", " - ").replace("\u2013", "-")
    text = text.replace("\u2022", "* ").replace("\u2026", "...").replace("\u00a0", " ")

    # 3. Unicode normalization and safe Latin-1 fallback
    normalized = unicodedata.normalize("NFKD", text)
    safe_chars = []
    for c in normalized:
        # Keep printable ASCII and Latin-1 characters
        if ord(c) < 256:
            safe_chars.append(c)
        else:
            safe_chars.append(" ")
    return "".join(safe_chars)


class CyberDossierPDF(FPDF):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.use_unicode_font = False
        self._init_fonts()

    def _init_fonts(self):
        """Attempts to register system TrueType font for Unicode, with safe fallback"""
        # Common Windows font paths
        win_arial = "C:/Windows/Fonts/arial.ttf"
        win_arial_bd = "C:/Windows/Fonts/arialbd.ttf"
        win_arial_it = "C:/Windows/Fonts/ariali.ttf"

        if os.path.exists(win_arial):
            try:
                self.add_font("ArialUni", "", win_arial)
                if os.path.exists(win_arial_bd):
                    self.add_font("ArialUni", "B", win_arial_bd)
                if os.path.exists(win_arial_it):
                    self.add_font("ArialUni", "I", win_arial_it)
                self.use_unicode_font = True
            except Exception:
                self.use_unicode_font = False

    def get_body_font(self) -> str:
        return "ArialUni" if self.use_unicode_font else "Helvetica"

    def header(self):
        # Header banner
        self.set_fill_color(15, 23, 42) # Slate 900
        self.rect(0, 0, 210, 28, "F")

        # Title
        self.set_xy(10, 5)
        self.set_font(self.get_body_font(), "B", 13)
        self.set_text_color(255, 255, 255)
        self.cell(
            190, 7,
            "NATIONAL CYBER CRIME REPORTING PORTAL (NCRP) / 1930 HELPLINE FORMAT",
            align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT
        )

        self.set_font(self.get_body_font(), "", 9)
        self.set_text_color(165, 180, 252) # Indigo 300
        self.cell(
            190, 6,
            "TrustPay Agentic AI & Blockchain Incident Verification Forensic Evidence Dossier",
            align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT
        )

        self.ln(6)

    def footer(self):
        self.set_y(-18)
        self.set_font(self.get_body_font(), "I", 8)
        self.set_text_color(148, 163, 184)
        self.cell(
            0, 5,
            "CONFIDENTIAL & PRIVILEGED - FOR LAW ENFORCEMENT & COMPLIANCE AUDIT PURPOSES ONLY",
            align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT
        )
        self.cell(
            0, 5,
            f"Page {self.page_no()}",
            align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT
        )


def generate_case_dossier_pdf(case_id: str, host_url: str = "http://127.0.0.1:5000") -> Optional[bytes]:
    """
    Generates a formal PDF forensic dossier for the given case_id.
    Embeds a QR code that directly links to the live on-chain verification URL.
    Safely sanitizes all incoming strings to prevent Unicode character errors.
    """
    case = get_case(case_id)
    if not case:
        return None

    # Public verification endpoint URL
    verify_url = f"{host_url}/verify/{case_id}"

    # Generate QR Code image for the verification URL
    temp_qr_path = os.path.join(tempfile.gettempdir(), f"qr_verify_{case_id}.png")
    try:
        qr_img = qrcode.make(verify_url)
        qr_img.save(temp_qr_path)
    except Exception as e:
        print(f"[Dossier] QR generation warning: {e}")
        temp_qr_path = ""

    pdf = CyberDossierPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()
    font_name = pdf.get_body_font()

    # Document Subtitle & Meta
    pdf.set_font(font_name, "B", 11)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(120, 6, f"INCIDENT REFERENCE: {sanitize_pdf_text(case['case_id'])}", new_x=XPos.RIGHT, new_y=YPos.TOP)

    status_str = f"BLOCKCHAIN STATUS: {case.get('blockchain_status', 'PENDING')}"
    pdf.set_font(font_name, "B", 9)
    if case.get("blockchain_status") == "ANCHORED":
        pdf.set_text_color(5, 150, 105) # Green
    else:
        pdf.set_text_color(217, 119, 6) # Amber
    pdf.cell(70, 6, status_str, align="R", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_draw_color(203, 213, 225)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(3)

    # Section 1: Executive Case Summary
    pdf.set_fill_color(241, 245, 249)
    pdf.rect(10, pdf.get_y(), 190, 22, "F")
    pdf.set_xy(12, pdf.get_y() + 2)

    risk_cat = sanitize_pdf_text(case.get("risk_category", "MEDIUM"))
    risk_score = case.get("risk_score", 50)
    created_at = sanitize_pdf_text(case.get("created_at", "N/A")[:19].replace("T", " "))
    amount = float(case.get("extracted_amount", 0.0))
    vpa = sanitize_pdf_text(case.get("beneficiary_vpa") or "N/A")

    pdf.set_font(font_name, "B", 9)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(60, 5, f"Date / Time (UTC): {created_at}", new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(65, 5, f"Target Payee VPA: {vpa}", new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(65, 5, f"Attempted Amount: INR {amount:,.2f}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_x(12)
    pdf.cell(60, 5, f"Assigned Risk: {risk_cat} ({risk_score}/100)", new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(65, 5, f"ML Fraud Probability: {float(case.get('ml_probability', 0.0))*100:.1f}%", new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.cell(65, 5, "Investigating Node: TrustPay-Localhost", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.ln(8)

    # Section 2: Submitted Message & Off-Chain Evidence
    pdf.set_font(font_name, "B", 10)
    pdf.set_text_color(30, 41, 59)
    pdf.cell(190, 6, "1. OFF-CHAIN EVIDENCE & SUSPICIOUS MESSAGE TRANSCRIPT", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font(font_name, "", 9)
    pdf.set_text_color(51, 65, 85)
    raw_msg = sanitize_pdf_text(case.get("user_message", "No message content recorded."))
    pdf.multi_cell(190, 5, f'"{raw_msg}"', border=1, fill=False)

    pdf.ln(4)

    # Section 3: AI Forensic Reasoning & Safety Verdict
    pdf.set_font(font_name, "B", 10)
    pdf.set_text_color(30, 41, 59)
    pdf.cell(190, 6, "2. AGENTIC AI FORENSIC FINDINGS & SAFETY RECOMMENDATIONS", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    explanation = sanitize_pdf_text(case.get("explanation", "No detailed findings available."))
    pdf.set_font(font_name, "", 8.5)
    pdf.set_text_color(71, 85, 105)
    pdf.multi_cell(190, 4.5, explanation)

    pdf.ln(3)

    recommendations = sanitize_pdf_text(case.get("recommendations", "No immediate actions recorded."))
    pdf.set_font(font_name, "B", 9)
    pdf.set_text_color(185, 28, 28) # Red
    pdf.cell(190, 5, "Mandatory Preventative Action Instructions:", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font(font_name, "", 8.5)
    pdf.set_text_color(71, 85, 105)
    pdf.multi_cell(190, 4.5, recommendations)

    pdf.ln(4)

    # Section 4: Explainable AI (XAI) Feature Contributions
    pdf.set_font(font_name, "B", 10)
    pdf.set_text_color(30, 41, 59)
    pdf.cell(190, 6, "3. EXPLAINABLE AI (XAI) MODEL DECISION BREAKDOWN (SHAP / RANDOM FOREST)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    xai_data = case.get("xai_breakdown", [])
    if xai_data:
        # Render Table Header
        pdf.set_fill_color(226, 232, 240)
        pdf.set_font(font_name, "B", 8)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(75, 5, "Key Predictive Feature", border=1, fill=True)
        pdf.cell(40, 5, "Value Observed", border=1, fill=True, align="C")
        pdf.cell(35, 5, "SHAP Impact", border=1, fill=True, align="C")
        pdf.cell(40, 5, "Risk Correlation", border=1, fill=True, align="C")
        pdf.ln()

        pdf.set_font(font_name, "", 8)
        for item in xai_data[:4]:
            feat_name = sanitize_pdf_text(str(item.get("display_name", item.get("feature"))))
            pdf.set_text_color(30, 41, 59)
            pdf.cell(75, 5, feat_name, border=1)
            pdf.cell(40, 5, f"{float(item.get('feature_value', 0)):,.1f}", border=1, align="C")
            imp = float(item.get("impact", 0.0))
            pdf.cell(35, 5, f"{imp:+.4f}", border=1, align="C")
            if item.get("direction") == "increases_risk":
                pdf.set_text_color(185, 28, 28)
                pdf.cell(40, 5, "INCREASES RISK", border=1, align="C")
            else:
                pdf.set_text_color(5, 150, 105)
                pdf.cell(40, 5, "REDUCES RISK", border=1, align="C")
            pdf.ln()
    else:
        pdf.set_font(font_name, "I", 8.5)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(
            190, 5,
            "Standard baseline distribution conforming to typical legitimate activity patterns.",
            new_x=XPos.LMARGIN, new_y=YPos.NEXT
        )

    pdf.ln(4)

    # Section 5: Cryptographic Blockchain Proof of Integrity & Embedded QR
    pdf.set_font(font_name, "B", 10)
    pdf.set_text_color(30, 41, 59)
    pdf.cell(190, 6, "4. CRYPTOGRAPHIC PROOF & ON-CHAIN ZERO-TRUST VERIFICATION", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Left box for hashes, right box for QR Code
    y_start = pdf.get_y()
    pdf.set_fill_color(248, 250, 252)
    pdf.rect(10, y_start, 140, 36, "F")
    pdf.rect(153, y_start, 47, 36, "F")

    pdf.set_xy(12, y_start + 2)
    pdf.set_font(font_name, "B", 8)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(136, 4, "Canonical SHA-256 Digest (reportHash):", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Courier", "B", 7)
    pdf.set_text_color(30, 41, 59)
    pdf.cell(136, 4, sanitize_pdf_text(case.get("report_hash", "UNHASHED")), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_x(12)
    pdf.set_font(font_name, "B", 8)
    pdf.set_text_color(71, 85, 105)
    pdf.cell(136, 4, "Blockchain Transaction Hash (txHash):", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Courier", "B", 7)
    pdf.set_text_color(30, 41, 59)
    pdf.cell(136, 4, sanitize_pdf_text(case.get("blockchain_tx_hash", "PENDING_BLOCKCHAIN_ANCHOR")), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_x(12)
    pdf.set_font(font_name, "", 7.5)
    pdf.set_text_color(100, 116, 139)
    blk_num = sanitize_pdf_text(str(case.get("blockchain_block_number") or "N/A"))
    pdf.cell(136, 4, f"Network: Hardhat Localnet (Chain ID 31337) | Block Height: #{blk_num}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_x(12)
    pdf.cell(136, 4, "Solidity Contract: TrustPayLedger.sol (0x5FbDB2315678afecb367f032d93F642f64180aa3)", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # Embed QR Code on the right side
    if temp_qr_path and os.path.exists(temp_qr_path):
        try:
            pdf.image(temp_qr_path, x=159, y=y_start + 2, w=35, h=30)
            pdf.set_xy(153, y_start + 32)
            pdf.set_font(font_name, "B", 6)
            pdf.set_text_color(79, 70, 229)
            pdf.cell(47, 3, "SCAN FOR ON-CHAIN VERIFICATION", align="C")
        except Exception as e:
            print(f"[Dossier] QR embed warning: {e}")
        finally:
            try:
                os.remove(temp_qr_path)
            except Exception:
                pass

    pdf.set_y(y_start + 40)
    pdf.set_font(font_name, "I", 7.5)
    pdf.set_text_color(148, 163, 184)
    pdf.cell(
        0, 4,
        "Forensic Authenticity Guarantee: Tampering with any database value alters the computed SHA-256 hash and invalidates this certificate.",
        align="C", new_x=XPos.LMARGIN, new_y=YPos.NEXT
    )

    # Output bytes
    return bytes(pdf.output())


if __name__ == "__main__":
    from core.db import get_all_cases
    cases = get_all_cases()
    if cases:
        cid = cases[0]["case_id"]
        pdf_bytes = generate_case_dossier_pdf(cid)
        print(f"Generated PDF for case {cid}: {len(pdf_bytes)} bytes")
        with open("sample_dossier.pdf", "wb") as f:
            f.write(pdf_bytes)
        print("Saved sample_dossier.pdf successfully!")
