"""
Proof request management endpoints.
"""
from fastapi import APIRouter, Depends, HTTPException, status, Header
from sqlalchemy.orm import Session
from pydantic import BaseModel
from datetime import datetime, timedelta
from typing import Optional
import uuid
import json
import httpx
import models
from database import get_db

router = APIRouter(prefix="/api/proof-requests", tags=["Proof Requests"])


class CreateProofRequestRequest(BaseModel):
    condition: str  # e.g., "age_over_18"
    expires_in: int = 300  # seconds
    callback_url: Optional[str] = None


class VerifierInfo(BaseModel):
    id: str
    id_fe: str
    name: str
    domain: str


class ClaimInfo(BaseModel):
    type: str
    min_age: int
    display: str


class ProofRequestResponse(BaseModel):
    proof_request_id: str
    request_token: str
    nonce: str
    verifier: VerifierInfo
    claim: ClaimInfo
    callback_url: Optional[str] = None
    expires_at: str
    issued_at: str
    request_signature: str


class ApproveProofRequestRequest(BaseModel):
    proof: dict
    public_signals: list
    nullifier_hash: Optional[str] = None


def _parse_min_age(condition: str) -> int:
    """Parse minimum age integer from a claim condition string (e.g. age_over_18)."""
    if condition == "age_over_18":
        return 18
    if condition == "age_over_21":
        return 21
    if condition.startswith("age_over_"):
        try:
            age = int(condition.split("age_over_", 1)[1])
            if 1 <= age <= 150:
                return age
        except ValueError:
            pass
    raise HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=f"Unsupported or invalid age condition: {condition}",
    )


@router.post("/", response_model=ProofRequestResponse)
async def create_proof_request(
    request: CreateProofRequestRequest,
    authorization: Optional[str] = Header(None),
    db: Session = Depends(get_db)
):
    """
    Verifier creates a signed proof request with a single-use field nonce.
    Returns QR-encodable consent JSON.
    """
    import crypto_utils

    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing API key"
        )

    api_key = authorization.replace("Bearer ", "").replace("bearer ", "")
    verifier = db.query(models.Verifier).filter_by(api_key=api_key).first()

    if not verifier or not verifier.active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key"
        )

    min_age = _parse_min_age(request.condition)
    request_id = str(uuid.uuid4())
    request_token = f"req_{uuid.uuid4().hex}"
    nonce = crypto_utils.generate_field_nonce()
    verifier_id_fe = crypto_utils.verifier_id_to_field(verifier.verifier_id)
    now_dt = datetime.utcnow()
    expires_dt = now_dt + timedelta(seconds=request.expires_in)

    signed_payload = {
        "proof_request_id": request_id,
        "verifier_id": verifier.verifier_id,
        "verifier_id_fe": verifier_id_fe,
        "claim_type": request.condition,
        "min_age": min_age,
        "nonce": nonce,
        "expires_at": expires_dt.isoformat(),
        "issued_at": now_dt.isoformat(),
    }
    request_signature = crypto_utils.sign_proof_request(signed_payload)

    proof_request = models.ProofRequest(
        proof_request_id=request_id,
        verifier_id=verifier.verifier_id,
        claim_type=request.condition,
        min_age=min_age,
        nonce=nonce,
        request_signature=request_signature,
        expires_at=expires_dt,
        callback_url=request.callback_url,
        status="pending"
    )

    db.add(proof_request)
    db.commit()

    return {
        "proof_request_id": request_id,
        "request_token": request_token,
        "nonce": nonce,
        "verifier": {
            "id": verifier.verifier_id,
            "id_fe": verifier_id_fe,
            "name": verifier.company_name,
            "domain": verifier.domain
        },
        "claim": {
            "type": request.condition,
            "min_age": min_age,
            "display": f"Are you {min_age} or older?"
        },
        "callback_url": request.callback_url,
        "expires_at": expires_dt.isoformat(),
        "issued_at": now_dt.isoformat(),
        "request_signature": request_signature,
    }


@router.get("/{request_id}")
async def get_proof_request(
    request_id: str,
    db: Session = Depends(get_db)
):
    """
    Get proof request details for consent screen.
    """
    import crypto_utils

    proof_request = db.query(models.ProofRequest).filter_by(
        proof_request_id=request_id
    ).first()

    if not proof_request:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Proof request not found"
        )

    if datetime.utcnow() > proof_request.expires_at:
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Proof request expired"
        )

    verifier = db.query(models.Verifier).filter_by(
        verifier_id=proof_request.verifier_id
    ).first()

    claim_displays = {
        "age_over_18": "Are you 18 or older?",
        "age_over_21": "Are you 21 or older?",
    }

    proof_id = None
    if proof_request.status == "approved":
        proof = db.query(models.Proof).filter_by(
            claim_type=proof_request.claim_type,
            result=proof_request.presentation_result
        ).order_by(models.Proof.created_at.desc()).first()
        if proof:
            proof_id = proof.proof_id

    return {
        "proof_request_id": proof_request.proof_request_id,
        "verifier_id": proof_request.verifier_id,
        "verifier_id_fe": crypto_utils.verifier_id_to_field(proof_request.verifier_id),
        "claim_type": proof_request.claim_type,
        "min_age": proof_request.min_age,
        "nonce": proof_request.nonce,
        "request_signature": proof_request.request_signature,
        "claim_display": claim_displays.get(
            proof_request.claim_type,
            f"Are you {proof_request.min_age} or older?"
        ),
        "verifier_name": verifier.company_name if verifier else "Unknown",
        "verifier_domain": verifier.domain if verifier else "unknown",
        "expires_at": proof_request.expires_at.isoformat(),
        "status": proof_request.status,
        "presentation_result": proof_request.presentation_result,
        "proof_id": proof_id
    }


@router.post("/{request_id}/approve")
async def approve_proof_request(
    request_id: str,
    request: ApproveProofRequestRequest,
    db: Session = Depends(get_db)
):
    """
    Deterministic verifier endpoint for proof submission.
    Enforces: request status, expiration, public signal binding (verifierId, nonce,
    minAge, date freshness, trusted issuer), Groth16 verification, and atomic
    nullifier/nonce consumption.
    """
    from jose import jwt
    from sqlalchemy.exc import IntegrityError
    import os
    import crypto_utils
    import issuer_signing
    import zk_verifier

    proof_request = db.query(models.ProofRequest).filter_by(
        proof_request_id=request_id
    ).first()

    if not proof_request:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Proof request not found"
        )

    if proof_request.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Proof request already {proof_request.status} (replay rejected)."
        )

    if datetime.utcnow() > proof_request.expires_at:
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Proof request expired"
        )

    verifier = db.query(models.Verifier).filter_by(
        verifier_id=proof_request.verifier_id
    ).first()

    if not verifier:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Verifier configuration missing."
        )

    # 1. Validate public_signals format & extract bound fields
    # Signal order from age_verify.circom:
    # [0]=verified, [1]=nullifier, [2]=verifierId, [3]=nonce,
    # [4]=currentYear, [5]=currentMonth, [6]=currentDay, [7]=minAge, [8]=Ax, [9]=Ay
    try:
        zk_verifier.validate_public_signals_format(request.public_signals)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Malformed public signals: {exc}")

    sig_verified = str(request.public_signals[0])
    sig_nullifier = str(request.public_signals[1])
    sig_verifier_id = str(request.public_signals[2])
    sig_nonce = str(request.public_signals[3])
    sig_year = int(request.public_signals[4])
    sig_month = int(request.public_signals[5])
    sig_day = int(request.public_signals[6])
    sig_min_age = int(request.public_signals[7])
    sig_ax = str(request.public_signals[8])
    sig_ay = str(request.public_signals[9])

    if sig_verified != "1":
        raise HTTPException(status_code=400, detail="Circuit output 'verified' is not 1.")

    expected_verifier_fe = crypto_utils.verifier_id_to_field(proof_request.verifier_id)
    if sig_verifier_id != expected_verifier_fe:
        raise HTTPException(status_code=400, detail="Verifier ID mismatch in public signals.")

    if sig_nonce != proof_request.nonce:
        raise HTTPException(status_code=400, detail="Request nonce mismatch in public signals.")

    if sig_min_age != proof_request.min_age:
        raise HTTPException(status_code=400, detail="Minimum age predicate mismatch in public signals.")

    # Date freshness check (UTC today, or +-1 day if PRUFEN_ALLOW_DATE_SKEW=1)
    today_utc = datetime.utcnow().date()
    try:
        proof_date = datetime(sig_year, sig_month, sig_day).date()
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid date in public signals.")

    max_skew_days = 1 if os.getenv("PRUFEN_ALLOW_DATE_SKEW") == "1" else 0
    if abs((today_utc - proof_date).days) > max_skew_days:
        raise HTTPException(status_code=400, detail="Stale or future date in public signals.")

    # Trusted issuer key check
    try:
        trusted_pub = issuer_signing.load_public_key()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Trusted issuer key unavailable: {exc}")

    if sig_ax != str(trusted_pub["Ax"]) or sig_ay != str(trusted_pub["Ay"]):
        raise HTTPException(status_code=400, detail="Untrusted issuer public key in proof.")

    if request.nullifier_hash is not None and str(request.nullifier_hash) != sig_nullifier:
        raise HTTPException(status_code=400, detail="Nullifier mismatch between payload and public signals.")

    # 2. Check Nullifier pre-existence
    if db.query(models.NullifierRegistry).filter_by(nullifier_hash=sig_nullifier).first():
        raise HTTPException(status_code=400, detail="Proof has already been used (nullifier spent).")

    # 3. Verify Groth16 Proof cryptographically
    try:
        is_valid = zk_verifier.verify_groth16_proof(request.public_signals, request.proof)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Proof verification error: {exc}")

    if not is_valid:
        raise HTTPException(status_code=400, detail="Invalid Zero-Knowledge Proof.")

    # 4. Atomic request consumption + nullifier persistence
    try:
        updated_rows = (
            db.query(models.ProofRequest)
            .filter(
                models.ProofRequest.proof_request_id == request_id,
                models.ProofRequest.status == "pending",
            )
            .update({"status": "approved", "presentation_result": True})
        )
        if updated_rows != 1:
            db.rollback()
            raise HTTPException(status_code=409, detail="Proof request already consumed concurrently.")

        result = True
        salt = crypto_utils.generate_salt()
        verifier_hash = crypto_utils.compute_verifier_hash(verifier.api_key, salt)
        proof_id = f"pf_{uuid.uuid4().hex[:12]}"

        payload = {
            "sub": proof_id,
            "claim": proof_request.claim_type,
            "result": result,
            "verifier_hash": verifier_hash,
            "salt": salt,
            "nonce": sig_nonce,
            "iat": datetime.utcnow(),
            "exp": datetime.utcnow() + timedelta(seconds=300)
        }

        private_key = crypto_utils.load_private_key_bytes()
        jwt_token = jwt.encode(
            payload,
            private_key,
            algorithm="RS256",
            headers={"kid": "prufen-2024-01"}
        )

        proof = models.Proof(
            proof_id=proof_id,
            user_id="zk-anonymous-user",
            claim_type=proof_request.claim_type,
            result=result,
            verifier_hash=verifier_hash,
            jwt_token=jwt_token,
            expires_at=datetime.utcnow() + timedelta(seconds=300),
            max_access=1,
            access_count=0
        )
        db.add(proof)

        audit = models.AuditLog(
            proof_id=proof_id,
            action="created",
            extra_data=json.dumps({
                "claim_type": proof_request.claim_type,
                "data_deleted": True,
                "privacy_preserved": True
            })
        )
        db.add(audit)

        nullifier_entry = models.NullifierRegistry(
            nullifier_hash=sig_nullifier,
            verifier_id=proof_request.verifier_id,
            nonce=proof_request.nonce,
            proof_id=proof_id
        )
        db.add(nullifier_entry)

        used_nonce = models.UsedNonce(
            nonce=proof_request.nonce,
            expires_at=proof_request.expires_at
        )
        db.add(used_nonce)
        db.commit()
    except HTTPException:
        raise
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=400, detail="Nullifier or nonce already spent (concurrent replay).")
    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Internal error storing proof result: {str(e)}"
        )

    # 5. Send webhook notification if provided
    if proof_request.callback_url:
        try:
            import base64
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding

            cb_payload = {
                "proof_request_id": request_id,
                "status": "approved",
                "proof_url": f"http://localhost:8000/api/proofs/{proof_id}"
            }
            payload_str = json.dumps(cb_payload, separators=(',', ':'))
            timestamp = str(int(datetime.utcnow().timestamp()))
            message = f"{timestamp}.{payload_str}".encode()

            rsa_priv = crypto_utils.load_private_key()
            signature = rsa_priv.sign(message, padding.PKCS1v15(), hashes.SHA256())
            signature_b64 = base64.b64encode(signature).decode()

            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(
                    proof_request.callback_url,
                    content=payload_str,
                    headers={
                        "Content-Type": "application/json",
                        "X-Prufen-Signature": signature_b64,
                        "X-Prufen-Timestamp": timestamp
                    }
                )
        except Exception as e:
            print(f"Webhook delivery failed: {e}")

    return {
        "status": "success",
        "proof_id": proof_id,
        "nullifier": sig_nullifier,
        "message": "Proof verified and recorded. Raw attributes never left the holder."
    }


@router.post("/{request_id}/reject")
async def reject_proof_request(
    request_id: str,
    db: Session = Depends(get_db)
):
    """
    User rejects proof request.
    """
    # Fetch proof request
    proof_request = db.query(models.ProofRequest).filter_by(
        proof_request_id=request_id
    ).first()
    
    if not proof_request:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Proof request not found"
        )
    
    # Update status
    proof_request.status = "rejected"
    db.commit()
    
    # Send webhook notification if provided
    if proof_request.callback_url:
        try:
            import json
            import base64
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding
            import crypto_utils
            from datetime import datetime
            
            payload = {
                "proof_request_id": request_id,
                "status": "rejected"
            }
            payload_str = json.dumps(payload, separators=(',', ':'))
            timestamp = str(int(datetime.utcnow().timestamp()))
            
            message = f"{timestamp}.{payload_str}".encode()
            
            private_key = crypto_utils.load_private_key()
            signature = private_key.sign(
                message,
                padding.PKCS1v15(),
                hashes.SHA256()
            )
            signature_b64 = base64.b64encode(signature).decode()
            
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(
                    proof_request.callback_url,
                    content=payload_str,
                    headers={
                        "Content-Type": "application/json",
                        "X-Prufen-Signature": signature_b64,
                        "X-Prufen-Timestamp": timestamp
                    }
                )
        except Exception as e:
            print(f"Webhook delivery failed: {e}")
            
    return {"status": "rejected"}
