"""
Database models for Prüfen privacy-preserving verification platform.
"""
from sqlalchemy import Column, String, Integer, Boolean, DateTime, Text, Date
from sqlalchemy.sql import func
from database import Base
import uuid


class Verifier(Base):
    """Registered verifiers who can request proofs."""
    __tablename__ = "verifiers"

    verifier_id = Column(String(50), primary_key=True, default=lambda: f"ver_{uuid.uuid4().hex[:12]}")
    company_name = Column(String(255), nullable=False)
    domain = Column(String(255), nullable=False)
    api_key = Column(String(64), unique=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    active = Column(Boolean, default=True)


class ProofRequest(Base):
    """Verification requests created by verifiers."""
    __tablename__ = "proof_requests"

    proof_request_id = Column(String(50), primary_key=True)
    verifier_id = Column(String(50), nullable=False)
    claim_type = Column(String(100), nullable=False)  # e.g., "age_over_18"
    min_age = Column(Integer, nullable=False, default=18)
    nonce = Column(String(100), unique=True, index=True, nullable=False)
    request_signature = Column(Text, nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    callback_url = Column(String(500), nullable=True)
    status = Column(String(20), default="pending")  # pending, approved, rejected, expired
    presentation_result = Column(Boolean, nullable=True)  # True (Pass) / False (Fail)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class MockUser(Base):
    """Mock user accounts for demonstration (NOT for production)."""
    __tablename__ = "mock_users"

    user_id = Column(String(50), primary_key=True, default=lambda: f"usr_{uuid.uuid4().hex[:12]}")
    email = Column(String(255), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    name = Column(String(255), nullable=False)
    dob = Column(Date, nullable=False)  # Only for demo purposes
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class Proof(Base):
    """Generated cryptographic proofs."""
    __tablename__ = "proofs"

    proof_id = Column(String(50), primary_key=True)
    user_id = Column(String(50), nullable=False)
    claim_type = Column(String(100), nullable=False)
    result = Column(Boolean, nullable=False)  # YES/NO result (no raw data!)
    verifier_hash = Column(String(64), nullable=False)  # SHA-256 of verifier API key + salt
    jwt_token = Column(Text, nullable=False)  # Signed JWT containing proof
    expires_at = Column(DateTime(timezone=True), nullable=False)
    max_access = Column(Integer, default=1)  # Single-use by default
    access_count = Column(Integer, default=0)
    accessed_at = Column(DateTime(timezone=True), nullable=True)
    deleted = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class AuditLog(Base):
    """Immutable audit trail of all proof operations."""
    __tablename__ = "audit_log"

    log_id = Column(Integer, primary_key=True, autoincrement=True)
    proof_id = Column(String(50), nullable=False)
    action = Column(String(50), nullable=False)  # created, accessed, expired, deleted
    timestamp = Column(DateTime(timezone=True), server_default=func.now())
    extra_data = Column(Text, nullable=True)  # JSON string with additional details


class UsedNonce(Base):
    """Track used nonces to prevent replay attacks."""
    __tablename__ = "used_nonces"

    nonce = Column(String(100), primary_key=True)
    used_at = Column(DateTime(timezone=True), server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=False)


class NullifierRegistry(Base):
    """Tracks spent nullifiers to prevent replay attacks."""
    __tablename__ = "nullifier_registry"

    id = Column(Integer, primary_key=True, autoincrement=True)
    nullifier_hash = Column(String(100), unique=True, index=True, nullable=False)
    verifier_id = Column(String(50), nullable=True)
    nonce = Column(String(100), nullable=True)
    proof_id = Column(String(50), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

from pydantic import BaseModel, Field
from typing import Optional

class IssueCredentialRequest(BaseModel):
    commitment: str = Field(
        ...,
        description="Poseidon(birthYear, birthMonth, birthDay, Huser) expressed as a decimal string."
    )
    user_id: str = Field(
        ...,
        description="Opaque user identifier"
    )

class SignedCredential(BaseModel):
    commitment: str = Field(..., description="The commitment that was signed.")
    R8x: str        = Field(..., description="EdDSA signature R8 x-coordinate.")
    R8y: str        = Field(..., description="EdDSA signature R8 y-coordinate.")
    S: str          = Field(..., description="EdDSA signature scalar S.")
    Ax: str         = Field(..., description="Issuer BabyJubJub public key x.")
    Ay: str         = Field(..., description="Issuer BabyJubJub public key y.")
    issued_at: str  = Field(..., description="ISO 8601 UTC timestamp.")
    issuer: str     = Field("prufen-issuer-v1", description="Issuer identifier.")
