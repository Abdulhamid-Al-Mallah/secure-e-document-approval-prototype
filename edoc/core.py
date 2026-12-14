"""Core logic for the Secure E-Document Approval Prototype.

Three ideas are combined here:

1. Hashing      - SHA-256 turns a document of any size into a 32-byte
                  fingerprint. Changing one byte of the document changes it.
2. Public keys  - an RSA key pair. The private key stays with the approver and
                  creates signatures; the public key is shared and checks them.
3. Signing      - the approver signs an "approval record" that contains the
                  document hash, who approved, the decision and the time.

Nothing in this module prints or reads input, so the command line and the
graphical interface can both use it.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

KEY_SIZE = 2048
ALGORITHM = "RSA-2048 / RSASSA-PSS / SHA-256"
RECORD_VERSION = 1
RECORD_SUFFIX = ".approval.json"
DECISIONS = ("APPROVED", "REJECTED")

# Fields covered by the signature, in the order they are written to the record.
SIGNED_FIELDS = (
    "version",
    "document_name",
    "document_sha256",
    "signer",
    "role",
    "decision",
    "comment",
    "signed_at",
    "algorithm",
    "public_key_fingerprint",
)


class ApprovalError(Exception):
    """A problem the user can fix: wrong passphrase, unreadable file, etc."""


# --------------------------------------------------------------------------
# Hashing
# --------------------------------------------------------------------------

def hash_bytes(data: bytes) -> str:
    """SHA-256 of some bytes, as 64 hexadecimal characters."""
    return hashlib.sha256(data).hexdigest()


def hash_file(path: str | Path) -> str:
    """SHA-256 of a file, read in chunks so large documents are fine."""
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise ApprovalError(f"Cannot read document: {exc}") from exc
    return digest.hexdigest()


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------

def generate_key_pair() -> rsa.RSAPrivateKey:
    """Create a new RSA private key (the public key is derived from it)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)


def private_key_to_pem(key: rsa.RSAPrivateKey, passphrase: str | None = None) -> bytes:
    """Serialise a private key. With a passphrase the file is encrypted."""
    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
    else:
        encryption = serialization.NoEncryption()
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )


def public_key_to_pem(key: rsa.RSAPublicKey) -> bytes:
    return key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def save_key_pair(
    key: rsa.RSAPrivateKey,
    directory: str | Path,
    name: str,
    passphrase: str | None = None,
) -> tuple[Path, Path]:
    """Write <name>_private.pem and <name>_public.pem. Returns both paths."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    private_path = directory / f"{name}_private.pem"
    public_path = directory / f"{name}_public.pem"
    if private_path.exists() or public_path.exists():
        raise ApprovalError(
            f"A key named '{name}' already exists in {directory}. "
            "Choose another name so the old key is not overwritten."
        )
    private_path.write_bytes(private_key_to_pem(key, passphrase))
    public_path.write_bytes(public_key_to_pem(key.public_key()))
    return private_path, public_path


def is_private_key_encrypted(path: str | Path) -> bool:
    try:
        return b"ENCRYPTED" in Path(path).read_bytes()
    except OSError as exc:
        raise ApprovalError(f"Cannot read private key: {exc}") from exc


def load_private_key(path: str | Path, passphrase: str | None = None) -> rsa.RSAPrivateKey:
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise ApprovalError(f"Cannot read private key: {exc}") from exc
    password = passphrase.encode("utf-8") if passphrase else None
    try:
        key = serialization.load_pem_private_key(data, password=password)
    except TypeError as exc:
        # Raised when a passphrase is missing, or given for an unencrypted key.
        raise ApprovalError(f"Private key passphrase problem: {exc}") from exc
    except ValueError as exc:
        raise ApprovalError(
            "Could not open the private key. The passphrase is wrong or the "
            "file is not a PEM private key."
        ) from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ApprovalError("Only RSA private keys are supported.")
    return key


def load_public_key(path: str | Path) -> rsa.RSAPublicKey:
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise ApprovalError(f"Cannot read public key: {exc}") from exc
    try:
        key = serialization.load_pem_public_key(data)
    except ValueError as exc:
        raise ApprovalError("The file is not a PEM public key.") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise ApprovalError("Only RSA public keys are supported.")
    return key


def fingerprint(key: rsa.RSAPublicKey) -> str:
    """SHA-256 of the public key. A short way to say *which* key was used."""
    der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hash_bytes(der)


# --------------------------------------------------------------------------
# Signing
# --------------------------------------------------------------------------

def _pss() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def canonical_payload(record: dict) -> bytes:
    """The exact bytes that get signed.

    Only the SIGNED_FIELDS are used, with sorted keys and no extra spaces, so
    the signer and the verifier always build identical bytes from the record.
    """
    payload = {name: record[name] for name in SIGNED_FIELDS}
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sign_document(
    document_path: str | Path,
    private_key: rsa.RSAPrivateKey,
    signer: str,
    role: str = "",
    decision: str = "APPROVED",
    comment: str = "",
) -> dict:
    """Hash the document and sign an approval record for it."""
    decision = decision.upper()
    if decision not in DECISIONS:
        raise ApprovalError(f"Decision must be one of: {', '.join(DECISIONS)}")
    if not signer.strip():
        raise ApprovalError("The signer name cannot be empty.")

    document_path = Path(document_path)
    record = {
        "version": RECORD_VERSION,
        "document_name": document_path.name,
        "document_sha256": hash_file(document_path),
        "signer": signer.strip(),
        "role": role.strip(),
        "decision": decision,
        "comment": comment.strip(),
        "signed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "algorithm": ALGORITHM,
        "public_key_fingerprint": fingerprint(private_key.public_key()),
    }
    signature = private_key.sign(canonical_payload(record), _pss(), hashes.SHA256())
    record["signature"] = base64.b64encode(signature).decode("ascii")
    return record


def default_record_path(document_path: str | Path) -> Path:
    document_path = Path(document_path)
    return document_path.with_name(document_path.name + RECORD_SUFFIX)


def save_record(record: dict, path: str | Path) -> Path:
    path = Path(path)
    path.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def load_record(path: str | Path) -> dict:
    try:
        record = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ApprovalError(f"Cannot read approval record: {exc}") from exc
    except ValueError as exc:
        raise ApprovalError("The approval record is not valid JSON.") from exc
    if not isinstance(record, dict):
        raise ApprovalError("The approval record is not a JSON object.")
    missing = [n for n in (*SIGNED_FIELDS, "signature") if n not in record]
    if missing:
        raise ApprovalError(
            "The approval record is missing fields: " + ", ".join(missing)
        )
    return record


# --------------------------------------------------------------------------
# Verifying
# --------------------------------------------------------------------------

@dataclass
class Check:
    name: str
    passed: bool
    detail: str


@dataclass
class VerificationResult:
    checks: list[Check] = field(default_factory=list)
    record: dict = field(default_factory=dict)

    @property
    def valid(self) -> bool:
        return bool(self.checks) and all(c.passed for c in self.checks)

    def summary(self) -> str:
        if self.valid:
            r = self.record
            role = f" ({r['role']})" if r.get("role") else ""
            return (
                f"VALID - document {r['decision']} by {r['signer']}{role} "
                f"at {r['signed_at']}"
            )
        failed = [c.name for c in self.checks if not c.passed]
        return "INVALID - failed: " + ", ".join(failed)


def verify_document(
    document_path: str | Path,
    record: dict,
    public_key: rsa.RSAPublicKey,
) -> VerificationResult:
    """Run the three checks that together prove an approval is genuine.

    1. Integrity     - the document still has the hash that was signed.
    2. Key identity  - the public key supplied is the one named in the record.
    3. Authenticity  - the signature over the record is mathematically valid
                       for that public key, so the record was not edited and
                       was produced by the holder of the private key.
    """
    result = VerificationResult(record=record)

    actual_hash = hash_file(document_path)
    same_hash = actual_hash == record["document_sha256"]
    result.checks.append(Check(
        "Document integrity",
        same_hash,
        "SHA-256 matches the signed hash." if same_hash else
        "The document has changed since it was signed.\n"
        f"    signed hash : {record['document_sha256']}\n"
        f"    current hash: {actual_hash}",
    ))

    key_fp = fingerprint(public_key)
    same_key = key_fp == record["public_key_fingerprint"]
    result.checks.append(Check(
        "Public key identity",
        same_key,
        "The public key matches the fingerprint in the record." if same_key else
        "This is not the public key named in the record.",
    ))

    try:
        signature = base64.b64decode(record["signature"], validate=True)
        public_key.verify(signature, canonical_payload(record), _pss(), hashes.SHA256())
        signature_ok = True
        detail = "The signature is valid for this public key."
    except (InvalidSignature, ValueError, TypeError):
        signature_ok = False
        detail = (
            "The signature does not match. Either the approval record was "
            "edited, or it was signed with a different private key."
        )
    result.checks.append(Check("Signature", signature_ok, detail))

    return result
