# Measure audit and full-read cost on localhost.
# Run from the src directory:
#   ..\.venv\Scripts\python.exe eval\run_measurements.py

import json
import os
import platform
import statistics
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "code"))

import crypto
import merkle
import server
import utils
from client import ClientSession

TRIALS = 5
OUTPUT = os.path.join(os.path.dirname(__file__), "measurement_results.json")


def median(values):
    return statistics.median(values)


def canonical_length(session, plaintext):
    object_raw = b"\x11" * 16
    payload, cek = crypto.sign_encrypt(object_raw, plaintext, session.signing_key)
    headers = crypto.wrap_cek(object_raw, cek, [session.encryption_key.public_key()])
    return len(merkle.encode_canonical(1, payload, headers))


def plaintext_for_cap(session):
    """Largest plaintext whose one-recipient canonical blob fits the frame."""
    empty = canonical_length(session, b"")
    grown = canonical_length(session, b"\x00" * 1000)
    if grown - empty != 1000:
        raise RuntimeError("canonical length is not linear in the plaintext")
    room = utils.LARGEST_CANONICAL_BYTES - empty
    # Stay a few bytes under the cap so a different nonce length cannot overflow it.
    return max(0, room - 16)


def measure(session, label, size):
    created = session.new_object()
    assert created["status"] == "ok", created
    object_id = created["object_id"]
    written = session.write(object_id, b"\x00" * size)
    assert written["status"] == "ok", written
    checkpoint = session.checkpoint.current(object_id)
    audit_times = []
    logical = None
    for _ in range(TRIALS):
        started = time.perf_counter()
        result = session.audit(object_id)
        audit_times.append(time.perf_counter() - started)
        assert result["status"] == "verified", result
        logical = result["logical_bytes"]
        sample_size = result["sample_size"]
    audit_wire = session.last_response_bytes
    read_times = []
    for _ in range(TRIALS):
        started = time.perf_counter()
        result = session.read(object_id)
        read_times.append(time.perf_counter() - started)
        assert result["status"] == "ok" and result["fresh"] is True, result
    read_wire = session.last_response_bytes
    deleted = session.delete(object_id)
    assert deleted["status"] == "ok", deleted
    canonical = checkpoint["total_bytes"]
    return {
        "label": label,
        "plaintext_bytes": size,
        "canonical_bytes": canonical,
        "block_count": checkpoint["block_count"],
        "sample_size": sample_size,
        "logical_audit_bytes": logical,
        "share_of_object": logical / canonical if canonical else None,
        "audit_response_bytes": audit_wire,
        "read_response_bytes": read_wire,
        "median_audit_seconds": median(audit_times),
        "median_read_seconds": median(read_times),
    }


def main():
    # A fresh directory each run. Reusing eval-storage keeps the old username
    # registered under a different derived key, and signup then fails.
    with tempfile.TemporaryDirectory(prefix="eval-storage-") as storage:
        _run(storage)


def _run(storage):
    handle = server.serve_background({
        "storage_root": storage,
        "bind_ip": "127.0.0.1",
        "port": 0,
    })
    config = {
        "username": "measure",
        "password": "measure-password-secret",
        "server_ip": "127.0.0.1",
        "server_port": handle.port,
        "server_cert_sha256": handle.fingerprint,
        "kdf_iterations": 100000,
        "timeout_seconds": 120,
        "checkpoint_path": os.path.join(storage, "measure-checkpoints.json"),
        "trusted_users": {},
        "trusted_owners": {},
    }
    session = ClientSession(config)
    try:
        session.connect()
        signup = session.signup()
        if signup.get("status") != "ok":
            raise RuntimeError(f"signup failed: {signup}")
        sizes = [
            ("empty", 0),
            ("32 B", 32),
            ("256 KiB", 256 * 1024),
            ("4 MiB", 4 * 1024 * 1024),
            ("16 MiB", 16 * 1024 * 1024),
            ("max", plaintext_for_cap(session)),
        ]
        rows = []
        for label, size in sizes:
            print(f"measuring {label} ({size} bytes)", flush=True)
            rows.append(measure(session, label, size))
            print(
                f"  canonical={rows[-1]['canonical_bytes']} "
                f"audit_logical={rows[-1]['logical_audit_bytes']} "
                f"audit_s={rows[-1]['median_audit_seconds']:.4f} "
                f"read_s={rows[-1]['median_read_seconds']:.4f}",
                flush=True,
            )
        document = {
            "python": sys.version,
            "platform": platform.platform(),
            "trials": TRIALS,
            "max_message_bytes": utils.MAX_MESSAGE_BYTES,
            "largest_canonical_bytes": utils.LARGEST_CANONICAL_BYTES,
            "rows": rows,
        }
        with open(OUTPUT, "w", encoding="utf-8") as handle_out:
            json.dump(document, handle_out, indent=2)
            handle_out.write("\n")
        print(f"wrote {OUTPUT}")
    finally:
        session.close()
        handle.stop.set()
        if handle.socket is not None:
            handle.socket.close()
        handle.thread.join(timeout=5)


if __name__ == "__main__":
    main()
