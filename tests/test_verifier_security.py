"""
tests/test_verifier_security.py
Suite B — Verifier Security, Request Substitution, Replay & Concurrency Tests
"""
import concurrent.futures
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from database import Base, get_db  # noqa: E402
import models  # noqa: E402
import crypto_utils  # noqa: E402
import issuer_signing  # noqa: E402
from main import app  # noqa: E402

import tempfile
_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
_engine = create_engine(f"sqlite:///{_tmp_db.name}", connect_args={"check_same_thread": False, "timeout": 10})
_Session = sessionmaker(autocommit=False, autoflush=False, bind=_engine)

def _override_get_db():
    db = _Session()
    try:
        yield db
    finally:
        db.close()

client = TestClient(app)

API_KEY_A = "pk_verifier_a_test_key"
API_KEY_B = "pk_verifier_b_test_key"


@pytest.fixture(autouse=True)
def clean_db():
    prev_overrides = dict(app.dependency_overrides)
    app.dependency_overrides[get_db] = _override_get_db
    Base.metadata.drop_all(bind=_engine)
    Base.metadata.create_all(bind=_engine)
    db = _Session()
    db.add(models.Verifier(
        verifier_id="ver_test_a",
        company_name="Verifier A",
        domain="a.example.com",
        api_key=API_KEY_A,
        active=True,
    ))
    db.add(models.Verifier(
        verifier_id="ver_test_b",
        company_name="Verifier B",
        domain="b.example.com",
        api_key=API_KEY_B,
        active=True,
    ))
    db.commit()
    db.close()
    yield
    app.dependency_overrides = prev_overrides


def _create_req(api_key=API_KEY_A, condition="age_over_18", expires_in=300):
    r = client.post(
        "/api/proof-requests/",
        json={"condition": condition, "expires_in": expires_in},
        headers={"Authorization": f"Bearer {api_key}"},
    )
    assert r.status_code == 200, r.text
    return r.json()


def _valid_signals(req_data, nullifier="12345678901234567890"):
    today = datetime.utcnow().date()
    pub = issuer_signing.load_public_key()
    return [
        "1",
        nullifier,
        req_data["verifier"]["id_fe"],
        req_data["nonce"],
        str(today.year),
        str(today.month),
        str(today.day),
        str(req_data["claim"]["min_age"]),
        str(pub["Ax"]),
        str(pub["Ay"]),
    ]


class TestVerifierSecuritySuiteB:
    @patch("zk_verifier.verify_groth16_proof", return_value=True)
    def test_valid_bound_request_accepted(self, mock_verify):
        req = _create_req()
        signals = _valid_signals(req)
        r = client.post(
            f"/api/proof-requests/{req['proof_request_id']}/approve",
            json={"proof": {"pi_a": ["1"]}, "public_signals": signals, "nullifier_hash": signals[1]},
        )
        assert r.status_code == 200
        assert r.json()["status"] == "success"

    @patch("zk_verifier.verify_groth16_proof", return_value=True)
    def test_wrong_verifier_id_rejected(self, mock_verify):
        req_a = _create_req(API_KEY_A)
        req_b = _create_req(API_KEY_B)
        signals = _valid_signals(req_b)  # Bound to Verifier B
        signals[3] = req_a["nonce"]      # Even with A's nonce
        r = client.post(
            f"/api/proof-requests/{req_a['proof_request_id']}/approve",
            json={"proof": {"pi_a": ["1"]}, "public_signals": signals},
        )
        assert r.status_code == 400
        assert "verifier" in r.json()["detail"].lower()

    @patch("zk_verifier.verify_groth16_proof", return_value=True)
    def test_wrong_min_age_rejected(self, mock_verify):
        req = _create_req(condition="age_over_21")
        signals = _valid_signals(req)
        signals[7] = "18"  # Proof for 18+ submitted to 21+ request
        r = client.post(
            f"/api/proof-requests/{req['proof_request_id']}/approve",
            json={"proof": {"pi_a": ["1"]}, "public_signals": signals},
        )
        assert r.status_code == 400
        assert "age" in r.json()["detail"].lower()

    @patch("zk_verifier.verify_groth16_proof", return_value=True)
    def test_stale_date_rejected(self, mock_verify):
        req = _create_req()
        signals = _valid_signals(req)
        signals[4] = "2020"  # Stale year
        r = client.post(
            f"/api/proof-requests/{req['proof_request_id']}/approve",
            json={"proof": {"pi_a": ["1"]}, "public_signals": signals},
        )
        assert r.status_code == 400
        assert "date" in r.json()["detail"].lower()

    @patch("zk_verifier.verify_groth16_proof", return_value=True)
    def test_untrusted_issuer_rejected(self, mock_verify):
        req = _create_req()
        signals = _valid_signals(req)
        signals[8] = "99999999"  # Untrusted Ax
        r = client.post(
            f"/api/proof-requests/{req['proof_request_id']}/approve",
            json={"proof": {"pi_a": ["1"]}, "public_signals": signals},
        )
        assert r.status_code == 400
        assert "issuer" in r.json()["detail"].lower()

    @patch("zk_verifier.verify_groth16_proof", return_value=True)
    def test_wrong_nonce_substitution_rejected(self, mock_verify):
        req1 = _create_req()
        req2 = _create_req()
        signals = _valid_signals(req1)  # Has req1's nonce
        r = client.post(
            f"/api/proof-requests/{req2['proof_request_id']}/approve",
            json={"proof": {"pi_a": ["1"]}, "public_signals": signals},
        )
        assert r.status_code == 400
        assert "nonce" in r.json()["detail"].lower()

    @patch("zk_verifier.verify_groth16_proof", return_value=True)
    def test_expired_request_rejected(self, mock_verify):
        req = _create_req(expires_in=-10)
        signals = _valid_signals(req)
        r = client.post(
            f"/api/proof-requests/{req['proof_request_id']}/approve",
            json={"proof": {"pi_a": ["1"]}, "public_signals": signals},
        )
        assert r.status_code == 410

    @patch("zk_verifier.verify_groth16_proof", return_value=True)
    def test_same_request_replay_rejected(self, mock_verify):
        req = _create_req()
        signals = _valid_signals(req, nullifier="777777777777")
        r1 = client.post(
            f"/api/proof-requests/{req['proof_request_id']}/approve",
            json={"proof": {"pi_a": ["1"]}, "public_signals": signals},
        )
        assert r1.status_code == 200
        r2 = client.post(
            f"/api/proof-requests/{req['proof_request_id']}/approve",
            json={"proof": {"pi_a": ["1"]}, "public_signals": signals},
        )
        assert r2.status_code in (400, 409)

    @patch("zk_verifier.verify_groth16_proof", return_value=True)
    def test_concurrent_replay_only_one_accepted(self, mock_verify):
        req = _create_req()
        signals = _valid_signals(req, nullifier="888888888888")

        def submit():
            return client.post(
                f"/api/proof-requests/{req['proof_request_id']}/approve",
                json={"proof": {"pi_a": ["1"]}, "public_signals": signals},
            ).status_code

        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
            codes = list(ex.map(lambda _: submit(), range(5)))

        assert codes.count(200) == 1
        assert all(c in (400, 409) for c in codes if c != 200)

    def test_request_signature_tampering_detected(self):
        req = _create_req()
        payload = {
            "proof_request_id": req["proof_request_id"],
            "verifier_id": req["verifier"]["id"],
            "verifier_id_fe": req["verifier"]["id_fe"],
            "claim_type": req["claim"]["type"],
            "min_age": req["claim"]["min_age"],
            "nonce": req["nonce"],
            "expires_at": req["expires_at"],
            "issued_at": req["issued_at"],
        }
        assert crypto_utils.verify_proof_request_signature(payload, req["request_signature"]) is True
        tampered = dict(payload, min_age=10)
        assert crypto_utils.verify_proof_request_signature(tampered, req["request_signature"]) is False
