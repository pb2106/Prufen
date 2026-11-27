"""
tests/test_privacy.py
Suite C — Privacy & Unlinkability Property Tests
"""
import sys
from pathlib import Path
from unittest.mock import patch
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from database import Base, get_db  # noqa: E402
import models  # noqa: E402
import issuer_signing  # noqa: E402
from main import app  # noqa: E402

_engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
_Session = sessionmaker(autocommit=False, autoflush=False, bind=_engine)

def _override_get_db():
    db = _Session()
    try:
        yield db
    finally:
        db.close()

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_db():
    prev_overrides = dict(app.dependency_overrides)
    app.dependency_overrides[get_db] = _override_get_db
    Base.metadata.drop_all(bind=_engine)
    Base.metadata.create_all(bind=_engine)
    db = _Session()
    db.add(models.Verifier(
        verifier_id="ver_priv_1",
        company_name="Shop 1",
        domain="shop1.example",
        api_key="pk_priv_1",
        active=True,
    ))
    db.commit()
    db.close()
    yield
    app.dependency_overrides = prev_overrides


@patch("zk_verifier.verify_groth16_proof", return_value=True)
def test_no_pii_or_holder_id_stored_in_backend(mock_verify):
    r_req = client.post(
        "/api/proof-requests/",
        json={"condition": "age_over_18"},
        headers={"Authorization": "Bearer pk_priv_1"},
    )
    req = r_req.json()
    today = datetime.utcnow().date()
    pub = issuer_signing.load_public_key()
    signals = [
        "1",
        "999000111222333",
        req["verifier"]["id_fe"],
        req["nonce"],
        str(today.year),
        str(today.month),
        str(today.day),
        "18",
        str(pub["Ax"]),
        str(pub["Ay"]),
    ]
    r_app = client.post(
        f"/api/proof-requests/{req['proof_request_id']}/approve",
        json={"proof": {"pi_a": ["1"]}, "public_signals": signals},
    )
    assert r_app.status_code == 200
    proof_id = r_app.json()["proof_id"]

    db = _Session()
    stored_proof = db.query(models.Proof).filter_by(proof_id=proof_id).first()
    assert stored_proof is not None
    assert stored_proof.user_id == "zk-anonymous-user"
    assert "1990" not in stored_proof.jwt_token
    db.close()
