"""Baseline mission document service: create a document and its digest."""
import hashlib
import json


def issue(document: dict) -> dict:
    payload = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    return {"document": document, "sha256": hashlib.sha256(payload).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(issue({"id": "MS-001", "status": "ready", "classification": "synthetic"})))
