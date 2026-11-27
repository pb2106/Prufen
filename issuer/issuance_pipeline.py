"""
issuer/issuance_pipeline.py

Realistic, deterministic + heuristic document/DOB validation pipeline for
Prüfen credential issuance (Phase 2).

Note: Deepfake/liveness CNNs are intentionally NOT claimed here; this module
implements and evaluates field validation, calendar consistency, MRZ/checksum
verification, and metadata tamper checks.
"""
from dataclasses import dataclass
from datetime import date
from typing import Dict, List, Tuple
import re


@dataclass
class IssuanceValidationResult:
    accepted: bool
    manual_review: bool
    confidence: float
    reasons: List[str]


def validate_dob_fields(birth_year: int, birth_month: int, birth_day: int, today: date = None) -> Tuple[bool, str]:
    today = today or date.today()
    if not (1900 <= birth_year <= today.year):
        return False, "birth_year out of range [1900, current_year]"
    try:
        dob = date(birth_year, birth_month, birth_day)
    except ValueError as exc:
        return False, f"invalid calendar date: {exc}"
    if dob > today:
        return False, "birth_date is in the future"
    return True, "ok"


def compute_mrz_check_digit(data: str) -> int:
    weights = [7, 3, 1]
    total = 0
    for idx, ch in enumerate(data):
        if "0" <= ch <= "9":
            val = int(ch)
        elif "A" <= ch <= "Z":
            val = ord(ch) - ord("A") + 10
        elif ch == "<":
            val = 0
        else:
            val = 0
        total += val * weights[idx % 3]
    return total % 10


def evaluate_document_submission(doc: Dict) -> IssuanceValidationResult:
    """
    Validate a structured document submission before signing a commitment:
      - Required fields present
      - Valid calendar DOB
      - Document not expired
      - MRZ DOB check digit matches
      - OCR confidence & tamper heuristic score within thresholds
    """
    reasons: List[str] = []
    confidence = float(doc.get("ocr_confidence", 0.0))
    tamper_score = float(doc.get("tamper_score", 0.0))  # 0.0 = clean, 1.0 = tampered

    ok_dob, dob_msg = validate_dob_fields(
        int(doc.get("birth_year", 0)),
        int(doc.get("birth_month", 0)),
        int(doc.get("birth_day", 0)),
    )
    if not ok_dob:
        reasons.append(dob_msg)

    expiry_str = doc.get("expiry_date", "")
    try:
        expiry = date.fromisoformat(expiry_str)
        if expiry < date.today():
            reasons.append("document expired")
    except ValueError:
        reasons.append("invalid expiry_date")

    mrz_dob = doc.get("mrz_dob", "")  # YYMMDD
    mrz_check = doc.get("mrz_dob_check", -1)
    if not re.fullmatch(r"\d{6}", str(mrz_dob)) or compute_mrz_check_digit(str(mrz_dob)) != int(mrz_check):
        reasons.append("mrz_dob checksum mismatch")

    if tamper_score >= 0.7:
        reasons.append("high tamper score")

    if reasons:
        return IssuanceValidationResult(accepted=False, manual_review=False, confidence=confidence, reasons=reasons)

    if confidence < 0.80 or tamper_score >= 0.40:
        return IssuanceValidationResult(
            accepted=False,
            manual_review=True,
            confidence=confidence,
            reasons=["borderline confidence or tamper score requires manual review"],
        )

    return IssuanceValidationResult(accepted=True, manual_review=False, confidence=confidence, reasons=["ok"])
