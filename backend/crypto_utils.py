"""
Cryptographic utilities for Prüfen proof generation and verification.
"""
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
import os
import secrets
import hashlib

# Determine key paths based on environment
if os.getenv("VERCEL") == "1":
    PRIVATE_KEY_PATH = "/tmp/keys/private_key.pem"
    PUBLIC_KEY_PATH = "/tmp/keys/public_key.pem"
else:
    PRIVATE_KEY_PATH = "keys/private_key.pem"
    PUBLIC_KEY_PATH = "keys/public_key.pem"


def generate_rsa_keypair(private_key_path: str = PRIVATE_KEY_PATH,
                         public_key_path: str = PUBLIC_KEY_PATH):
    """
    Generate RSA-2048 key pair for JWT signing.
    Saves keys to specified paths.
    """
    # Create keys directory if it doesn't exist
    os.makedirs(os.path.dirname(private_key_path), exist_ok=True)

    # Generate private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    # Serialize private key
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    # Serialize public key
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Write to files
    with open(private_key_path, "wb") as f:
        f.write(private_pem)

    with open(public_key_path, "wb") as f:
        f.write(public_pem)

    print(f"✓ RSA key pair generated:")
    print(f"  Private key: {private_key_path}")
    print(f"  Public key:  {public_key_path}")


def load_private_key(path: str = PRIVATE_KEY_PATH):
    """Load private key from PEM file."""
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(),
            password=None,
            backend=default_backend()
        )


def load_private_key_bytes(path: str = PRIVATE_KEY_PATH) -> bytes:
    """Load private key as raw bytes (PEM)."""
    with open(path, "rb") as f:
        return f.read()


def load_public_key(path: str = PUBLIC_KEY_PATH):
    """Load public key from PEM file."""
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(
            f.read(),
            backend=default_backend()
        )


def generate_nonce(length: int = 32) -> str:
    """Generate cryptographically secure random nonce."""
    return secrets.token_hex(length)


def generate_salt(length: int = 16) -> str:
    """Generate random salt for verifier binding."""
    return secrets.token_hex(length)


def compute_verifier_hash(api_key: str, salt: str) -> str:
    """
    Compute SHA-256 hash of verifier API key + salt.
    This binds the proof to a specific verifier.
    """
    return hashlib.sha256((api_key + salt).encode()).hexdigest()


def generate_api_key() -> str:
    """Generate secure API key for verifiers."""
    return f"pk_{secrets.token_urlsafe(32)}"


BN128_FR_ORDER = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def verifier_id_to_field(verifier_id: str) -> str:
    """Deterministically map a verifier_id string to a BN128 scalar field element."""
    digest = hashlib.sha256(verifier_id.encode("utf-8")).digest()
    val = int.from_bytes(digest, "big") % BN128_FR_ORDER
    if val == 0:
        val = 1
    return str(val)


def generate_field_nonce() -> str:
    """Generate a cryptographically random 250-bit nonce < BN128_FR_ORDER as decimal string."""
    val = secrets.randbits(250)
    if val == 0:
        val = 1
    return str(val)


def canonical_request_bytes(payload: dict) -> bytes:
    """Canonical JSON serialization for signing/verifying proof requests."""
    import json
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_proof_request(payload: dict) -> str:
    """Sign a proof request payload with the backend RSA private key (base64)."""
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    private_key = load_private_key()
    sig = private_key.sign(
        canonical_request_bytes(payload),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return base64.b64encode(sig).decode("ascii")


def verify_proof_request_signature(payload: dict, signature_b64: str) -> bool:
    """Verify an RSA-SHA256 proof request signature."""
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.exceptions import InvalidSignature

    try:
        public_key = load_public_key()
        sig = base64.b64decode(signature_b64)
        public_key.verify(
            sig,
            canonical_request_bytes(payload),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return True
    except (InvalidSignature, Exception):
        return False


# Initialize keys on module import if they don't exist
if not os.path.exists(PRIVATE_KEY_PATH):
    print("🔐 Generating RSA key pair for first-time setup...")
    generate_rsa_keypair(PRIVATE_KEY_PATH, PUBLIC_KEY_PATH)

