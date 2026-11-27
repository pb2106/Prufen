"""
tests/test_issuance_pipeline.py
Tests for the evaluated issuance validation pipeline (Phase 2).
"""
import sys
from datetime import date, timedelta
from pathlib import Path

ISSUER_DIR = Path(__file__).resolve().parent.parent / "issuer"
sys.path.insert(0, str(ISSUER_DIR))

from issuance_pipeline import compute_mrz_check_digit, evaluate_document_submission  # noqa: E402


def _valid_doc():
    future = (date.today() + timedelta(days=365)).isoformat()
    mrz_dob = "900515"
    return {
        "birth_year": 1990,
        "birth_month": 5,
        "birth_day": 15,
        "expiry_date": future,
        "mrz_dob": mrz_dob,
        "mrz_dob_check": compute_mrz_check_digit(mrz_dob),
        "ocr_confidence": 0.96,
        "tamper_score": 0.05,
    }


def test_valid_document_accepted():
    res = evaluate_document_submission(_valid_doc())
    assert res.accepted is True
    assert res.manual_review is False


def test_expired_document_rejected():
    doc = _valid_doc()
    doc["expiry_date"] = "2020-01-01"
    res = evaluate_document_submission(doc)
    assert res.accepted is False
    assert "document expired" in res.reasons


def test_invalid_calendar_dob_rejected():
    doc = _valid_doc()
    doc["birth_month"] = 4
    doc["birth_day"] = 31
    res = evaluate_document_submission(doc)
    assert res.accepted is False


def test_mrz_checksum_mismatch_rejected():
    doc = _valid_doc()
    doc["mrz_dob_check"] = (doc["mrz_dob_check"] + 1) % 10
    res = evaluate_document_submission(doc)
    assert res.accepted is False
    assert "mrz_dob checksum mismatch" in res.reasons


def test_high_tamper_score_rejected():
    doc = _valid_doc()
    doc["tamper_score"] = 0.85
    res = evaluate_document_submission(doc)
    assert res.accepted is False


def test_borderline_confidence_flagged_for_manual_review():
    doc = _valid_doc()
    doc["ocr_confidence"] = 0.72
    res = evaluate_document_submission(doc)
    assert res.accepted is False
    assert res.manual_review is True
