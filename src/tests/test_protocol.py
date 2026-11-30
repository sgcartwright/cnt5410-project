import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "code"))

import pytest

import server
from client import ClientSession
from objects import Objects


@pytest.fixture
def running_server(tmp_path):
    storage = tmp_path / "storage"
    storage.mkdir()
    handle = server.serve_background({
        "storage_root": str(storage),
        "bind_ip": "127.0.0.1",
        "port": 0,
    })
    yield handle, storage
    handle.stop.set()
    if handle.socket is not None:
        handle.socket.close()
    handle.thread.join(timeout=5)


def make_client(tmp_path, handle, username):
    config = {
        "username": username,
        "password": f"pw-{username}-secret",
        "server_ip": "127.0.0.1",
        "server_port": handle.port,
        "server_cert_sha256": handle.fingerprint,
        "kdf_iterations": 1000,
        "timeout_seconds": 30,
        "checkpoint_path": str(tmp_path / f"{username}-checkpoints.json"),
        "trusted_users": {},
        "trusted_owners": {},
    }
    session = ClientSession(config)
    session.connect()
    assert session.sock.version() == "TLSv1.3"
    signup = session.signup()
    assert signup["status"] == "ok", signup
    return session


def test_tls_pin_rejects_a_different_fingerprint(tmp_path, running_server):
    handle, _storage = running_server
    config = {
        "username": "mallory",
        "password": "pw-mallory-secret",
        "server_ip": "127.0.0.1",
        "server_port": handle.port,
        "server_cert_sha256": "0" * 64,
        "kdf_iterations": 1000,
        "checkpoint_path": str(tmp_path / "mallory-checkpoints.json"),
    }
    session = ClientSession(config)
    with pytest.raises(ConnectionError):
        session.connect()


def test_round_trip_empty_short_and_nonsquare_tree(tmp_path, running_server):
    handle, _storage = running_server
    alice = make_client(tmp_path, handle, "alice")
    created = alice.new_object()
    object_id = created["object_id"]
    assert alice.write(object_id, b"")["status"] == "ok"
    empty = alice.read(object_id)
    assert empty["status"] == "ok" and empty["data"] == b"" and empty["fresh"] is True
    assert alice.audit(object_id)["status"] == "verified"

    short_id = alice.new_object()["object_id"]
    assert alice.write(short_id, b"short object")["status"] == "ok"
    assert alice.read(short_id)["data"] == b"short object"

    wide_id = alice.new_object()["object_id"]
    payload = b"w" * 9000
    written = alice.write(wide_id, payload)
    assert written["status"] == "ok"
    checkpoint = alice.checkpoint.current(wide_id)
    assert checkpoint["block_count"] >= 3
    assert checkpoint["block_count"] & (checkpoint["block_count"] - 1) != 0
    assert alice.read(wide_id)["data"] == payload
    assert alice.audit(wide_id)["status"] == "verified"
    listed = alice.list_objects()
    assert wide_id in listed["owned"]
    alice.close()


def test_hidden_existence_and_cross_user_denial(tmp_path, running_server):
    handle, _storage = running_server
    alice = make_client(tmp_path, handle, "alice2")
    bob = make_client(tmp_path, handle, "bob2")
    object_id = alice.new_object()["object_id"]
    alice.write(object_id, b"secret")
    missing = bob.info("ab" * 16)
    hidden = bob.info(object_id)
    assert missing["message"] == hidden["message"] == "Invalid object ID"
    assert bob.read(object_id)["message"] == "Invalid object ID"
    assert bob.write(object_id, b"nope")["status"] != "ok"
    alice.close()
    bob.close()


def test_share_read_only_revoke_rekey_and_old_snapshot(tmp_path, running_server):
    handle, storage = running_server
    alice = make_client(tmp_path, handle, "alice3")
    bob = make_client(tmp_path, handle, "bob3")
    alice.config["trusted_users"]["bob3"] = bob.public_keys()
    bob.config["trusted_owners"]["alice3"] = {
        "signing_public_key_b64": alice.public_keys()["signing_public_key_b64"],
    }
    object_id = alice.new_object()["object_id"]
    assert alice.write(object_id, b"version-one")["status"] == "ok"
    expiration = int(time.time()) + 3600
    shared = alice.share("bob3", object_id, "read", expiration)
    assert shared["status"] == "ok", shared
    pinned = bob.pin(object_id, "alice3")
    assert pinned["status"] == "ok", pinned
    assert bob.read(object_id)["data"] == b"version-one"
    assert bob.audit(object_id)["status"] == "verified"
    assert bob.write(object_id, b"recipient write")["message"] == "Invalid object ID"
    assert bob.share("alice3", object_id, "read", expiration)["status"] != "ok"

    bob_version = bob.checkpoint.current(object_id)["version"]
    assert alice.write(object_id, b"version-two")["status"] == "ok"
    assert alice.checkpoint.current(object_id)["version"] == bob_version + 1
    assert bob.checkpoint.current(object_id)["version"] == bob_version
    assert bob.audit(object_id)["status"] == "verified"
    assert bob.read(object_id)["data"] == b"version-one"

    old_cek = alice.checkpoint.current(object_id)["cek_b64"]
    assert alice.share("bob3", object_id, "revoke", 0)["status"] == "ok"
    assert alice.checkpoint.current(object_id)["rekey_required"] is True
    assert bob.read(object_id)["code"] == "unavailable" or bob.read(object_id)["message"] == "Invalid object ID"
    rewritten = alice.write(object_id, b"version-three")
    assert rewritten["status"] == "ok", rewritten
    assert alice.checkpoint.current(object_id)["cek_b64"] != old_cek
    assert alice.read(object_id)["data"] == b"version-three"
    assert "bob3" not in [item["username"] for item in alice.checkpoint.current(object_id)["recipients"]]
    alice.close()
    bob.close()
    assert storage.joinpath("audit.log").read_text(encoding="utf-8").find("version-three") == -1


def test_replay_stale_version_and_unauthorized_share(tmp_path, running_server):
    handle, _storage = running_server
    alice = make_client(tmp_path, handle, "alice4")
    bob = make_client(tmp_path, handle, "bob4")
    object_id = alice.new_object()["object_id"]
    assert alice.write(object_id, b"first")["status"] == "ok"

    import utils
    sent = []
    original = utils.send_message

    def spy(sock, payload):
        if sock is alice.sock:
            sent.append(payload)
        return original(sock, payload)

    utils.send_message = spy
    try:
        assert alice.info(object_id)["status"] == "ok"
    finally:
        utils.send_message = original
    original(alice.sock, sent[-1])
    response = utils.recv_message(alice.sock)
    decoded = utils.deserialize_command(response.decode("utf-8"))
    assert decoded["status"] == "error"
    assert "replay" in decoded["message"]

    stale = alice._send({
        "cmd": "write",
        "object_id": object_id,
        "base_version": 0,
        "version": 1,
        "canonical": b"\x00" * 120,
        "rekeyed": False,
    })
    assert stale["message"] == "stale version"
    alice.config["trusted_users"]["bob4"] = bob.public_keys()
    denied = bob.share("alice4", object_id, "read", int(time.time()) + 100)
    assert denied["status"] != "ok"
    alice.close()
    bob.close()


def test_checkpoint_survives_a_new_session(tmp_path, running_server):
    handle, _storage = running_server
    alice = make_client(tmp_path, handle, "alice5")
    object_id = alice.new_object()["object_id"]
    assert alice.write(object_id, b"persist me")["status"] == "ok"
    config = alice.config
    alice.close()
    again = ClientSession(config)
    again.connect()
    audited = again.audit(object_id)
    assert audited["status"] == "verified"
    assert again.read(object_id)["data"] == b"persist me"
    again.close()


def test_disk_faults_are_invalid_or_unavailable(tmp_path, running_server):
    handle, storage = running_server
    alice = make_client(tmp_path, handle, "alice6")
    object_id = alice.new_object()["object_id"]
    payload = b"f" * 9000
    assert alice.write(object_id, payload)["status"] == "ok"
    version = alice.checkpoint.current(object_id)["version"]
    path = Objects.version_path(object_id, str(storage), version)

    original = bytearray(open(path, "rb").read())
    flipped = bytearray(original)
    flipped[len(flipped) // 2] ^= 0x01
    open(path, "wb").write(flipped)
    assert alice.audit(object_id)["status"] == "invalid_proof"

    open(path, "wb").write(bytes(original[:10]))
    assert alice.audit(object_id)["status"] == "invalid_proof"

    other = alice.new_object()["object_id"]
    assert alice.write(other, b"other-object-bytes")["status"] == "ok"
    other_path = Objects.version_path(other, str(storage), 1)
    open(path, "wb").write(open(other_path, "rb").read())
    assert alice.audit(object_id)["status"] == "invalid_proof"

    os.remove(path)
    missing = alice.audit(object_id)
    assert missing["status"] == "unavailable"
    alice.close()


def test_timeout_does_not_advance_the_checkpoint(tmp_path, running_server):
    handle, _storage = running_server
    alice = make_client(tmp_path, handle, "alice7")
    object_id = alice.new_object()["object_id"]
    assert alice.write(object_id, b"kept")["status"] == "ok"
    real_send = alice._send

    def flaky(command):
        if command.get("cmd") == "write":
            return {"status": "timeout", "message": "Communication error: timed out"}
        return real_send(command)

    alice._send = flaky
    result = alice.write(object_id, b"maybe")
    assert result["status"] == "timeout"
    assert result["message"] == "pending write"
    assert alice.checkpoint.current(object_id)["version"] == 1
    assert alice.checkpoint.pending(object_id)["version"] == 2
    alice.close()


def test_delete_shreds_the_local_key(tmp_path, running_server):
    handle, _storage = running_server
    alice = make_client(tmp_path, handle, "alice8")
    object_id = alice.new_object()["object_id"]
    alice.write(object_id, b"gone")
    assert alice.delete(object_id)["status"] == "ok"
    assert alice.checkpoint.current(object_id) is None
    assert alice.info(object_id)["message"] == "Invalid object ID"
    alice.close()


def test_oversize_object_is_rejected(tmp_path, running_server):
    handle, storage = running_server
    alice = make_client(tmp_path, handle, "alice9")
    object_id = alice.new_object()["object_id"]
    import utils
    rejection = server.handle_write({
        "object_id": object_id,
        "canonical": b"x" * (utils.LARGEST_CANONICAL_BYTES + 1),
        "base_version": 0,
        "version": 1,
        "public_key": alice.signing_key.public_key().public_bytes_raw(),
        "rekeyed": True,
    }, str(storage))
    assert rejection["message"] == "object too large"
    alice.close()


def test_expired_share_is_hidden(tmp_path, running_server):
    handle, _storage = running_server
    alice = make_client(tmp_path, handle, "alice10")
    bob = make_client(tmp_path, handle, "bob10")
    alice.config["trusted_users"]["bob10"] = bob.public_keys()
    object_id = alice.new_object()["object_id"]
    alice.write(object_id, b"temporary")
    shared = alice.share("bob10", object_id, "read", int(time.time()) - 5)
    assert shared["status"] != "ok"
    alice.close()
    bob.close()
