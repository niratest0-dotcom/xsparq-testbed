"""Proposed change: add a real asymmetric signature to mission documents."""
import base64
import hashlib
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def issue(document: dict) -> dict:
    payload = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    key = ec.generate_private_key(ec.SECP256R1())
    signature = key.sign(payload, ec.ECDSA(hashes.SHA256()))
    # Demonstrate that the operation works, not just a scanner keyword.
    key.public_key().verify(signature, payload, ec.ECDSA(hashes.SHA256()))
    return {
        "document": document,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "signature": base64.b64encode(signature).decode(),
        "verification_key": key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode(),
    }


if __name__ == "__main__":
    print(json.dumps(issue({"id": "MS-001", "status": "ready", "classification": "synthetic"})))
