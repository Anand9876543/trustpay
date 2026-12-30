"""
TrustPay Multimodal Scam Scanner
Decodes QR Code payment payloads (specifically detecting Reverse QR UPI traps)
and extracts OCR text from payment screenshots with graceful fallbacks.
"""

import os
import re
import urllib.parse
from typing import Dict, Any, Optional, Union
import numpy as np
from PIL import Image

# OpenCV for QR detection
try:
    import cv2
    OPENCV_AVAILABLE = True
except ImportError:
    OPENCV_AVAILABLE = False
    cv2 = None

# Pytesseract for screenshot OCR
try:
    import pytesseract
    PYTESSERACT_AVAILABLE = True
except ImportError:
    PYTESSERACT_AVAILABLE = False
    pytesseract = None

# Qrcode for synthetic test generation
try:
    import qrcode
    QRCODE_AVAILABLE = True
except ImportError:
    QRCODE_AVAILABLE = False
    qrcode = None


class ScamScanner:
    def __init__(self):
        self.qr_detector = None
        if OPENCV_AVAILABLE and cv2 is not None:
            try:
                self.qr_detector = cv2.QRCodeDetector()
            except Exception as e:
                print(f"[Scanner] Warning: Could not initialize QRCodeDetector: {e}")

    def scan_image(self, image_data: Union[str, bytes, Image.Image]) -> Dict[str, Any]:
        """
        Main entry point: Scans an image (file path, raw bytes, or PIL Image)
        for both QR code payment payloads and screenshot text.
        """
        result = {
            "success": True,
            "qr_detected": False,
            "qr_raw_data": "",
            "is_upi_qr": False,
            "upi_metadata": {},
            "ocr_extracted_text": "",
            "combined_extracted_text": "",
            "debit_trap_flagged": False,
            "warning": None,
            "errors": []
        }

        # 1. Load image into both cv2 (numpy) and PIL formats
        cv_img, pil_img = self._load_image(image_data)
        if cv_img is None and pil_img is None:
            result["success"] = False
            result["errors"].append("Failed to decode image input. Unsupported format.")
            return result

        # 2. QR Code Decoding
        qr_text = self._detect_qr(cv_img, pil_img)
        if qr_text:
            result["qr_detected"] = True
            result["qr_raw_data"] = qr_text

            # Check for UPI URI scheme
            if qr_text.lower().startswith("upi://pay") or "upi://pay" in qr_text.lower():
                result["is_upi_qr"] = True
                result["debit_trap_flagged"] = True
                upi_meta = self._parse_upi_qr(qr_text)
                result["upi_metadata"] = upi_meta
                result["warning"] = (
                    "CRITICAL REVERSE QR DEBIT TRAP DETECTED: The scanned QR contains a 'upi://pay' payment URI. "
                    "In the UPI protocol, scanning this QR code in apps like Google Pay, PhonePe, or Paytm initiates a "
                    f"DEBIT (PAYMENT) from YOUR account to payee '{upi_meta.get('payee_name', 'Unknown')}' ({upi_meta.get('payee_vpa', 'Unknown')}). "
                    "A QR code can NEVER be used to receive, credit, or deposit funds into your bank account!"
                )
            elif "upi://" in qr_text.lower():
                result["is_upi_qr"] = True
                result["upi_metadata"] = self._parse_upi_qr(qr_text)

        # 3. OCR Text Extraction
        ocr_text = self._perform_ocr(pil_img, cv_img)
        if ocr_text:
            result["ocr_extracted_text"] = ocr_text

        # 4. Synthesize Combined Text for Agent / Rules Engine
        combined_parts = []
        if result["is_upi_qr"]:
            meta = result["upi_metadata"]
            pa = meta.get("payee_vpa", "unspecified@upi")
            pn = meta.get("payee_name", "Unknown Beneficiary")
            am = meta.get("amount", 0.0)
            tn = meta.get("transaction_note", "")
            amt_str = f" of Rs. {am:,.2f}" if am > 0 else ""
            combined_parts.append(
                f"Scanned UPI Payment QR Code (upi://pay) requesting transfer{amt_str} to beneficiary {pn} (UPI ID: {pa})."
            )
            if tn:
                combined_parts.append(f"Payment Note: '{tn}'.")
            combined_parts.append("Sender instructed user to scan this QR code to receive money (Reverse QR scam).")

        if result["ocr_extracted_text"]:
            combined_parts.append("Screenshot OCR Text: " + result["ocr_extracted_text"])

        result["combined_extracted_text"] = " \n".join(combined_parts)
        return result

    def _load_image(self, image_data):
        """Loads image data into cv2 ndarray and PIL Image"""
        cv_img = None
        pil_img = None

        try:
            # Handle FileStorage from Flask request.files or open file objects
            if hasattr(image_data, "read"):
                raw_bytes = image_data.read()
                if hasattr(image_data, "seek"):
                    image_data.seek(0)
                image_data = raw_bytes

            # Handle qrcode wrapper objects
            if hasattr(image_data, "_img"):
                image_data = image_data._img
            elif hasattr(image_data, "get_image"):
                image_data = image_data.get_image()

            if isinstance(image_data, str) and os.path.exists(image_data):
                pil_img = Image.open(image_data).convert("RGB")
                if OPENCV_AVAILABLE:
                    cv_img = cv2.imread(image_data)
            elif isinstance(image_data, (bytes, bytearray)):
                import io
                pil_img = Image.open(io.BytesIO(image_data)).convert("RGB")
                if OPENCV_AVAILABLE:
                    nparr = np.frombuffer(image_data, np.uint8)
                    cv_img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
            elif isinstance(image_data, Image.Image) or hasattr(image_data, "convert"):
                pil_img = image_data.convert("RGB")
                if OPENCV_AVAILABLE:
                    cv_img = cv2.cvtColor(np.array(pil_img), cv2.COLOR_RGB2BGR)
        except Exception as e:
            print(f"[Scanner] Image load error: {e}")

        # If cv_img is still None but pil_img is loaded, convert to cv_img
        if cv_img is None and pil_img is not None and OPENCV_AVAILABLE:
            try:
                cv_img = cv2.cvtColor(np.array(pil_img), cv2.COLOR_RGB2BGR)
            except Exception:
                pass

        return cv_img, pil_img

    def _detect_qr(self, cv_img, pil_img) -> str:
        """Detects QR code text using OpenCV detector with enhancement passes"""
        if cv_img is None or self.qr_detector is None:
            return ""

        try:
            # Pass 1: Standard direct detection
            decoded_info, points, _ = self.qr_detector.detectAndDecode(cv_img)
            if decoded_info:
                return decoded_info.strip()

            # Pass 2: Grayscale + Histogram Equalization for poorly lit screenshots
            gray = cv2.cvtColor(cv_img, cv2.COLOR_BGR2GRAY)
            decoded_info, points, _ = self.qr_detector.detectAndDecode(gray)
            if decoded_info:
                return decoded_info.strip()

            # Pass 3: Otsu Thresholding
            _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
            decoded_info, points, _ = self.qr_detector.detectAndDecode(thresh)
            if decoded_info:
                return decoded_info.strip()

        except Exception as e:
            print(f"[Scanner] QR detect error: {e}")

        return ""

    def _parse_upi_qr(self, uri: str) -> Dict[str, Any]:
        """
        Parses standard NPCI UPI URI parameters:
        upi://pay?pa=payee@vpa&pn=PayeeName&am=100.00&tn=Note&cu=INR
        """
        parsed = {
            "raw_uri": uri,
            "payee_vpa": "",
            "payee_name": "",
            "amount": 0.0,
            "transaction_note": "",
            "merchant_code": "",
            "currency": "INR",
            "is_debit_trap": True
        }

        try:
            # Extract query portion
            if "?" in uri:
                query_str = uri.split("?", 1)[1]
            else:
                query_str = uri

            params = urllib.parse.parse_qs(query_str)

            if "pa" in params and params["pa"]:
                parsed["payee_vpa"] = params["pa"][0].strip().lower()
            if "pn" in params and params["pn"]:
                parsed["payee_name"] = params["pn"][0].strip()
            if "am" in params and params["am"]:
                try:
                    parsed["amount"] = float(params["am"][0].strip())
                except ValueError:
                    parsed["amount"] = 0.0
            if "tn" in params and params["tn"]:
                parsed["transaction_note"] = params["tn"][0].strip()
            if "mc" in params and params["mc"]:
                parsed["merchant_code"] = params["mc"][0].strip()
            if "cu" in params and params["cu"]:
                parsed["currency"] = params["cu"][0].strip()

        except Exception as e:
            print(f"[Scanner] UPI parse error: {e}")

        return parsed

    def _perform_ocr(self, pil_img, cv_img) -> str:
        """
        Extracts text from screenshots using Tesseract if available,
        with automatic Gemini Vision multimodal OCR fallback.
        """
        if pil_img is None:
            return ""

        if PYTESSERACT_AVAILABLE and pytesseract is not None:
            try:
                text = pytesseract.image_to_string(pil_img)
                cleaned = " ".join(text.split()).strip()
                if cleaned:
                    return cleaned
            except Exception:
                # Tesseract binary missing or failed; fall through to Gemini Vision OCR
                pass

        # Fallback: Gemini Multimodal Vision OCR (handles dark mode & stylized fonts)
        api_key = os.environ.get("GEMINI_API_KEY", "").strip()
        if api_key and api_key != "your_gemini_api_key_here":
            try:
                from google import genai
                client = genai.Client(api_key=api_key)
                prompt = (
                    "Extract all visible text from this payment/SMS/chat screenshot verbatim. "
                    "Preserve amounts, URLs, UPI IDs, and phone numbers exactly. "
                    "Return only the extracted text, no commentary."
                )
                for model_name in (
                    "gemini-3.8-flash",
                    "gemini-flash-latest",
                    "gemini-3.1-flash-lite",
                    "gemini-flash-lite-latest",
                ):
                    try:
                        resp = client.models.generate_content(
                            model=model_name,
                            contents=[prompt, pil_img],
                        )
                        if resp and resp.text:
                            return " ".join(resp.text.split()).strip()
                    except Exception as model_err:
                        print(f"[Scanner] Vision OCR {model_name} failed: {model_err}")
            except Exception as e:
                print(f"[Scanner] Gemini Vision OCR error: {e}")

        return ""

    def generate_synthetic_upi_qr(
        self,
        payee_vpa: str = "olx.armyofficer99@upi",
        payee_name: str = "Captain Rajesh Army Buyer",
        amount: float = 25000.0,
        note: str = "Advance Payment for Furniture"
    ) -> Optional[Image.Image]:
        """
        Generates a synthetic UPI QR code image for unit tests and viva demonstration.
        """
        if not QRCODE_AVAILABLE or qrcode is None:
            return None

        upi_uri = (
            f"upi://pay?pa={urllib.parse.quote(payee_vpa)}"
            f"&pn={urllib.parse.quote(payee_name)}"
            f"&am={amount:.2f}"
            f"&cu=INR"
            f"&tn={urllib.parse.quote(note)}"
        )
        return qrcode.make(upi_uri)


_scanner_instance = None

def get_scanner() -> ScamScanner:
    global _scanner_instance
    if _scanner_instance is None:
        _scanner_instance = ScamScanner()
    return _scanner_instance


if __name__ == "__main__":
    scanner = get_scanner()
    # Test synthetic QR generation & reading
    test_img = scanner.generate_synthetic_upi_qr()
    if test_img:
        scan_res = scanner.scan_image(test_img)
        print("Scanned synthetic QR Result:")
        print("QR Detected:", scan_res["qr_detected"])
        print("Is UPI:", scan_res["is_upi_qr"])
        print("UPI Metadata:", scan_res["upi_metadata"])
        print("Warning:", scan_res["warning"])
