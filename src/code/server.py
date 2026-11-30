# fa26cnt5410 project - server.py

import glob
import json
import os
import socket
import ssl
import threading
import time
from collections import deque

import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from objects import Objects
import utils
import crypto
import merkle
import tlsutil
from limits import (
    MAX_SAMPLE,
    RATE_LIMIT_MAX,
    RATE_LIMIT_WINDOW_SECONDS,
    USER_QUOTA_BYTES,
)


THREAD_POOL_SIZE = 10

SIGNUP_LOCK = threading.RLock()
OBJECT_LOCK = threading.Lock()
AUDIT_LOCK = threading.Lock()

REPLAY = {}
REPLAY_LOCK = threading.Lock()
RATE_HITS = {}
RATE_LOCK = threading.Lock()


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _caller(command):
    return utils.bytes_to_b64(command["public_key"])


def _invalid_id():
    return {"status": "error", "code": "unavailable", "message": "Invalid object ID"}


def _bad(message, code="invalid"):
    return {"status": "error", "code": code, "message": message}


def _not_found_files(data_path, sidecar_path):
    return not os.path.isfile(data_path) or not os.path.isfile(sidecar_path)


def _load_metadata(sidecar_path):
    metadata = utils.read_json(sidecar_path)
    if not isinstance(metadata, dict):
        raise ValueError("Invalid object metadata")
    return metadata


def _allowed(metadata, caller, permission):
    permissions = metadata.get("acl", {}).get(caller, [])
    if permission not in permissions:
        return False
    expiration = metadata.get("expirations", {}).get(caller)
    if expiration is not None and int(time.time()) > int(expiration):
        return False
    return True


def _get_users(storage_root):
    registry_path = os.path.join(storage_root, "users.json")
    with SIGNUP_LOCK:
        users = utils.read_json(registry_path) if os.path.exists(registry_path) else {}
        if not isinstance(users, dict):
            raise ValueError("Invalid user registry")
        return users


def _find_user(users, signing_b64):
    for record in users.values():
        if isinstance(record, dict) and record.get("public_key_b64") == signing_b64:
            return record
    return None


def _write_users(storage_root, users):
    utils.write_json_atomic(os.path.join(storage_root, "users.json"), users)


def _create_index(owner, storage_root, kind):
    list_id = Objects.new_id()
    data_path, sidecar_path = Objects.get_path(list_id, storage_root)
    os.makedirs(os.path.dirname(data_path), exist_ok=True)

    metadata = {
        "object_id": list_id,
        "created_at": int(time.time()),
        "kind": kind,
        "owner_public_key_b64": owner,
        "acl": {owner: ["info", "list"]},
        "expirations": {},
    }

    created = []
    try:
        with open(data_path, "x", encoding="utf-8") as handle:
            created.append(data_path)
            json.dump({"object_ids": []}, handle)
        with open(sidecar_path, "x", encoding="utf-8") as handle:
            created.append(sidecar_path)
            json.dump(metadata, handle, indent=2)
    except Exception:
        for path in reversed(created):
            os.unlink(path)
        raise
    return list_id, created


def _read_index_ids(index_id, storage_root):
    index_path, _ = Objects.get_path(index_id, storage_root)
    index = utils.read_json(index_path)
    if not isinstance(index, dict) or not isinstance(index.get("object_ids"), list):
        raise ValueError("Invalid index")
    return index


def _mutate_index(index_id, storage_root, object_id, add):
    index_path, _ = Objects.get_path(index_id, storage_root)
    index = _read_index_ids(index_id, storage_root)
    ids = index["object_ids"]
    if add:
        if object_id not in ids:
            ids.append(object_id)
    else:
        index["object_ids"] = [item for item in ids if item != object_id]
    utils.write_json_atomic(index_path, index)


def _append_audit(storage_root, record):
    path = os.path.join(storage_root, "audit.log")
    line = json.dumps(record, sort_keys=True) + "\n"
    with AUDIT_LOCK:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(line)


def _remember_nonce(signing_b64, nonce, stamp):
    now = int(time.time())
    key = (signing_b64, nonce)
    with REPLAY_LOCK:
        stale = [item for item, seen_at in REPLAY.items() if now - seen_at > 120]
        for item in stale:
            del REPLAY[item]
        if key in REPLAY:
            return False
        REPLAY[key] = stamp
        return True


def _allow_rate(signing_b64):
    now = time.monotonic()
    with RATE_LOCK:
        hits = RATE_HITS.setdefault(signing_b64, deque())
        while hits and now - hits[0] > RATE_LIMIT_WINDOW_SECONDS:
            hits.popleft()
        if len(hits) >= RATE_LIMIT_MAX:
            return False
        hits.append(now)
        return True


def handle_client(conn, addr, storage_root):
    """Handle a single client connection."""
    assert conn is not None, "Connection must not be None"
    assert addr is not None, "Address must not be None"
    assert isinstance(storage_root, str) and len(storage_root) > 0, "Storage root must be non-empty string"
    try:
        while True:
            data = utils.recv_message(conn)
            if data is None:
                break
            command = None
            try:
                command = decode_and_verify_command(data)
                signing_b64 = _caller(command)
                nonce = command["authenticator"]["nonce"]
                stamp = command["authenticator"]["timestamp"]
                if not _remember_nonce(signing_b64, nonce, stamp):
                    response = _bad("replayed authenticator")
                elif not _allow_rate(signing_b64):
                    response = _bad("rate limit exceeded", code="rate_limit")
                else:
                    handler = HANDLERS.get(command.get("cmd"))
                    if handler is None:
                        response = _bad("Unknown command")
                    else:
                        response = handler(command, storage_root)
            except Exception as exc:
                response = _bad(f"Invalid command: {exc}")
            _append_audit(storage_root, _audit_record(command, response))
            utils.send_message(conn, utils.serialize_command(response).encode("utf-8"))
    except Exception as exc:
        print(f"Error handling client {addr}: {exc}")
    finally:
        conn.close()


def _audit_record(command, response):
    record = {
        "time": int(time.time()),
        "status": response.get("status"),
        "code": response.get("code"),
    }
    if isinstance(command, dict):
        record["cmd"] = command.get("cmd")
        object_id = command.get("object_id")
        if isinstance(object_id, str):
            record["object_id"] = object_id
        public_key = command.get("public_key")
        if isinstance(public_key, bytes):
            record["public_key_b64"] = utils.bytes_to_b64(public_key)
    return record


def handle_signup(command, storage_root):
    assert isinstance(command, dict), "Command must be dictionary"

    username = command.get("username")
    public_key_bytes = command.get("public_key")
    encryption_key = command.get("encryption_public_key")

    if not isinstance(username, str) or not username.strip():
        return _bad("Username must be non-empty")
    if not isinstance(public_key_bytes, bytes) or len(public_key_bytes) != 32:
        return _bad("Invalid signing public key")
    if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
        return _bad("Invalid encryption public key")

    public_key_b64 = utils.bytes_to_b64(public_key_bytes)
    encryption_b64 = utils.bytes_to_b64(encryption_key)
    registry_path = os.path.join(storage_root, "users.json")

    with SIGNUP_LOCK:
        users = _get_users(storage_root)
        if username in users:
            record = users[username]
            if (not isinstance(record, dict)
                    or not Objects.is_valid_id(record.get("list_object_id"))
                    or not Objects.is_valid_id(record.get("share_list_object_id"))):
                raise ValueError("Invalid user registry entry")
            if (record.get("public_key_b64") != public_key_b64
                    or record.get("encryption_public_key_b64") != encryption_b64):
                return _bad("Username already registered")
            return {
                "status": "ok",
                "username": username,
                "list_object_id": record["list_object_id"],
                "share_list_object_id": record["share_list_object_id"],
            }

        with OBJECT_LOCK:
            list_id, created = _create_index(public_key_b64, storage_root, "ownership_index")
            try:
                share_id, share_created = _create_index(
                    public_key_b64, storage_root, "share_index"
                )
                created.extend(share_created)
            except Exception:
                for path in reversed(created):
                    os.unlink(path)
                raise

            users[username] = {
                "public_key_b64": public_key_b64,
                "encryption_public_key_b64": encryption_b64,
                "list_object_id": list_id,
                "share_list_object_id": share_id,
                "bytes_used": 0,
            }
            try:
                utils.write_json_atomic(registry_path, users)
            except Exception:
                for path in reversed(created):
                    os.unlink(path)
                raise

    return {
        "status": "ok",
        "username": username,
        "list_object_id": list_id,
        "share_list_object_id": share_id,
    }


def handle_info(command, storage_root):
    assert isinstance(command, dict), "Command must be dictionary"
    object_id = command.get("object_id")
    if not Objects.is_valid_id(object_id):
        return _invalid_id()

    caller = _caller(command)
    data_path, sidecar_path = Objects.get_path(object_id, storage_root)
    with OBJECT_LOCK:
        if _not_found_files(data_path, sidecar_path):
            return _invalid_id()
        metadata = _load_metadata(sidecar_path)
        if not _allowed(metadata, caller, "info"):
            return _invalid_id()
        version = int(metadata.get("current_version") or 0)
        if version > 0:
            version_file = Objects.version_path(object_id, storage_root, version)
            size_bytes = os.path.getsize(version_file) if os.path.isfile(version_file) else 0
        else:
            size_bytes = 0
        info = {
            "object_id": object_id,
            "created_at": metadata["created_at"],
            "size_bytes": size_bytes,
            "permissions": metadata.get("acl", {}).get(caller, []),
            "current_version": version,
            "kind": metadata.get("kind", "object"),
        }
    return {"status": "ok", "info": info}


def handle_list(command, storage_root):
    assert isinstance(command, dict), "Command must be dictionary"
    caller = _caller(command)
    users = _get_users(storage_root)
    record = _find_user(users, caller)
    if record is None:
        return _bad("Signup required")
    if command.get("object_id") != record.get("list_object_id"):
        return _invalid_id()

    with OBJECT_LOCK:
        _, sidecar_path = Objects.get_path(record["list_object_id"], storage_root)
        metadata = _load_metadata(sidecar_path)
        if not _allowed(metadata, caller, "list"):
            return _invalid_id()
        owned = _read_index_ids(record["list_object_id"], storage_root)["object_ids"]
        shared = _read_index_ids(record["share_list_object_id"], storage_root)["object_ids"]
    return {"status": "ok", "owned": list(owned), "shared": list(shared)}


def _load_object(object_id, storage_root, caller, permission):
    if not Objects.is_valid_id(object_id):
        return None, _invalid_id()
    data_path, sidecar_path = Objects.get_path(object_id, storage_root)
    if _not_found_files(data_path, sidecar_path):
        return None, _invalid_id()
    metadata = _load_metadata(sidecar_path)
    if metadata.get("kind") != "object":
        return None, _invalid_id()
    if not _allowed(metadata, caller, permission):
        return None, _invalid_id()
    return metadata, None


def _commit_bytes(storage_root, caller, canonical):
    users = _get_users(storage_root)
    record = _find_user(users, caller)
    if record is None:
        return None, _bad("Signup required")
    used = int(record.get("bytes_used") or 0)
    if used + len(canonical) > USER_QUOTA_BYTES:
        return None, _bad("quota exceeded")
    record["bytes_used"] = used + len(canonical)
    _write_users(storage_root, users)
    return record, None


def _rollback_bytes(storage_root, caller, count):
    users = _get_users(storage_root)
    record = _find_user(users, caller)
    if record is None:
        return
    record["bytes_used"] = max(0, int(record.get("bytes_used") or 0) - count)
    _write_users(storage_root, users)


def _store_version(object_id, storage_root, metadata, caller, version, canonical, rekeyed):
    if metadata.get("rekey_required") and rekeyed is not True:
        return _bad("fresh object key required")
    record, error = _commit_bytes(storage_root, caller, canonical)
    if error is not None:
        return error
    path = Objects.version_path(object_id, storage_root, version)
    if os.path.exists(path):
        _rollback_bytes(storage_root, caller, len(canonical))
        return _bad("version already exists")
    try:
        with open(path, "wb") as handle:
            handle.write(canonical)
        metadata["current_version"] = version
        metadata["rekey_required"] = False
        _, sidecar_path = Objects.get_path(object_id, storage_root)
        utils.write_json_atomic(sidecar_path, metadata)
    except Exception:
        if os.path.exists(path):
            os.unlink(path)
        _rollback_bytes(storage_root, caller, len(canonical))
        raise
    return None


def handle_write(command, storage_root):
    assert isinstance(command, dict), "Command must be dictionary"
    object_id = command.get("object_id")
    canonical = command.get("canonical")
    base_version = command.get("base_version")
    version = command.get("version")
    if not isinstance(canonical, bytes) or len(canonical) < 1:
        return _bad("canonical bytes required")
    if len(canonical) > utils.LARGEST_CANONICAL_BYTES:
        return _bad("object too large")
    if not _is_int(base_version) or not _is_int(version) or version != base_version + 1 or version < 1:
        return _bad("invalid version")

    caller = _caller(command)
    with SIGNUP_LOCK:
        with OBJECT_LOCK:
            metadata, error = _load_object(object_id, storage_root, caller, "write")
            if error is not None:
                return error
            if int(metadata.get("current_version") or 0) != base_version:
                return _bad("stale version")
            try:
                parsed = merkle.decode_canonical(canonical)
            except ValueError:
                return _bad("invalid canonical object")
            if parsed["version"] != version:
                return _bad("canonical version mismatch")
            failure = _store_version(
                object_id, storage_root, metadata, caller, version, canonical,
                command.get("rekeyed") is True,
            )
            if failure is not None:
                return failure
    return {"status": "ok", "object_id": object_id, "version": version}


def handle_read(command, storage_root):
    assert isinstance(command, dict), "Command must be dictionary"
    object_id = command.get("object_id")
    requested = command.get("version")
    caller = _caller(command)
    with OBJECT_LOCK:
        metadata, error = _load_object(object_id, storage_root, caller, "read")
        if error is not None:
            return error
        current = int(metadata.get("current_version") or 0)
        version = current if requested is None else requested
        if not _is_int(version) or version < 1:
            return {"status": "error", "code": "unavailable", "message": "version unavailable"}
        path = Objects.version_path(object_id, storage_root, version)
        if not os.path.isfile(path):
            return {"status": "error", "code": "unavailable", "message": "version unavailable"}
        with open(path, "rb") as handle:
            canonical = handle.read()
    return {"status": "ok", "object_id": object_id, "version": version, "canonical": canonical}


def handle_audit(command, storage_root):
    assert isinstance(command, dict), "Command must be dictionary"
    object_id = command.get("object_id")
    version = command.get("version")
    indices = command.get("indices")
    request_id = command.get("request_id")
    if not isinstance(request_id, bytes) or len(request_id) != 16:
        return _bad("invalid request id")
    if not _is_int(version) or version < 1:
        return _bad("invalid version")
    if not isinstance(indices, list) or not indices or len(indices) > MAX_SAMPLE:
        return _bad("invalid sample")
    if any(not _is_int(index) for index in indices) or len(set(indices)) != len(indices):
        return _bad("invalid sample")

    caller = _caller(command)
    with OBJECT_LOCK:
        metadata, error = _load_object(object_id, storage_root, caller, "audit")
        if error is not None:
            return error
        path = Objects.version_path(object_id, storage_root, version)
        if not os.path.isfile(path):
            return {"status": "error", "code": "unavailable", "message": "version unavailable"}
        with open(path, "rb") as handle:
            canonical = handle.read()
        try:
            object_raw = merkle.object_id_bytes(object_id)
            blocks = merkle.split_blocks(canonical)
            levels = merkle.build_levels(object_raw, version, blocks)
        except (ValueError, TypeError):
            return _bad("invalid stored object")
        if any(index < 0 or index >= len(blocks) for index in indices):
            return _bad("sample index out of range")
        proofs = []
        for index in indices:
            proofs.append({
                "index": index,
                "block": blocks[index],
                "siblings": [
                    {"side": side, "hash": digest}
                    for side, digest in merkle.proof_for_index(levels, index)
                ],
            })
    return {
        "status": "ok",
        "object_id": object_id,
        "version": version,
        "request_id": request_id,
        "block_count": len(blocks),
        "total_bytes": len(canonical),
        "proofs": proofs,
    }


def _descriptor_from_command(command, owner_b64):
    root = command.get("root")
    signature = command.get("signature")
    recipient = command.get("recipient_public_key")
    expiration = command.get("expiration")
    block_size = command.get("block_size")
    block_count = command.get("block_count")
    total_bytes = command.get("total_bytes")
    version = command.get("version")
    if (not isinstance(root, bytes) or len(root) != 32
            or not isinstance(signature, bytes) or len(signature) != 64
            or not isinstance(recipient, bytes) or len(recipient) != 32):
        return None
    if not all(_is_int(item) for item in (expiration, block_size, block_count, total_bytes, version)):
        return None
    return {
        "version": version,
        "root_b64": utils.bytes_to_b64(root),
        "block_size": block_size,
        "block_count": block_count,
        "total_bytes": total_bytes,
        "signature_b64": utils.bytes_to_b64(signature),
        "owner_public_key_b64": owner_b64,
        "recipient_public_key_b64": utils.bytes_to_b64(recipient),
        "expiration": expiration,
    }


def handle_share(command, storage_root):
    assert isinstance(command, dict), "Command must be dictionary"
    object_id = command.get("object_id")
    access = command.get("access_rights")
    recipient_key = command.get("recipient_public_key")
    if access not in ("read", "revoke"):
        return _bad("unsupported access rights")
    if not isinstance(recipient_key, bytes) or len(recipient_key) != 32:
        return _bad("invalid recipient key")

    caller = _caller(command)
    recipient_b64 = utils.bytes_to_b64(recipient_key)
    if recipient_b64 == caller:
        return _bad("cannot share with yourself")

    with SIGNUP_LOCK:
        users = _get_users(storage_root)
        recipient = _find_user(users, recipient_b64)
        if recipient is None:
            return _bad("recipient is not registered")
        with OBJECT_LOCK:
            metadata, error = _load_object(object_id, storage_root, caller, "share")
            if error is not None:
                return error
            if access == "revoke":
                acl = metadata.setdefault("acl", {})
                acl.pop(recipient_b64, None)
                metadata.setdefault("expirations", {}).pop(recipient_b64, None)
                metadata.setdefault("descriptors", {}).pop(recipient_b64, None)
                metadata["rekey_required"] = True
                _, sidecar_path = Objects.get_path(object_id, storage_root)
                utils.write_json_atomic(sidecar_path, metadata)
                _mutate_index(recipient["share_list_object_id"], storage_root, object_id, add=False)
                return {"status": "ok", "object_id": object_id, "access_rights": "revoke"}

            expiration = command.get("expiration")
            if not _is_int(expiration) or expiration <= int(time.time()):
                return _bad("invalid expiration")
            canonical = command.get("canonical")
            base_version = command.get("base_version")
            version = command.get("version")
            if not isinstance(canonical, bytes) or not 1 <= len(canonical) <= utils.LARGEST_CANONICAL_BYTES:
                return _bad("object too large")
            if not _is_int(base_version) or not _is_int(version) or version != base_version + 1:
                return _bad("invalid version")
            if int(metadata.get("current_version") or 0) != base_version:
                return _bad("stale version")
            try:
                parsed = merkle.decode_canonical(canonical)
            except ValueError:
                return _bad("invalid canonical object")
            if parsed["version"] != version:
                return _bad("canonical version mismatch")
            descriptor = _descriptor_from_command(command, metadata["owner_public_key_b64"])
            if descriptor is None or descriptor["version"] != version:
                return _bad("invalid descriptor")
            failure = _store_version(
                object_id, storage_root, metadata, caller, version, canonical,
                command.get("rekeyed") is True,
            )
            if failure is not None:
                return failure
            metadata.setdefault("acl", {})[recipient_b64] = ["info", "read", "audit"]
            metadata.setdefault("expirations", {})[recipient_b64] = expiration
            metadata.setdefault("descriptors", {})[recipient_b64] = descriptor
            _, sidecar_path = Objects.get_path(object_id, storage_root)
            utils.write_json_atomic(sidecar_path, metadata)
            _mutate_index(recipient["share_list_object_id"], storage_root, object_id, add=True)
    return {"status": "ok", "object_id": object_id, "version": version, "access_rights": "read"}


def handle_descriptor(command, storage_root):
    object_id = command.get("object_id")
    caller = _caller(command)
    with OBJECT_LOCK:
        metadata, error = _load_object(object_id, storage_root, caller, "read")
        if error is not None:
            return error
        stored = metadata.get("descriptors", {}).get(caller)
        if not isinstance(stored, dict):
            return _invalid_id()
        descriptor = {
            "version": stored["version"],
            "root": utils.b64_to_bytes(stored["root_b64"]),
            "block_size": stored["block_size"],
            "block_count": stored["block_count"],
            "total_bytes": stored["total_bytes"],
            "signature": utils.b64_to_bytes(stored["signature_b64"]),
            "owner_public_key": utils.b64_to_bytes(stored["owner_public_key_b64"]),
            "recipient_public_key": utils.b64_to_bytes(stored["recipient_public_key_b64"]),
            "expiration": stored["expiration"],
        }
    return {"status": "ok", "object_id": object_id, "descriptor": descriptor}


def handle_new(command, storage_root):
    assert isinstance(command, dict), "Command must be dictionary"
    owner = _caller(command)
    users = _get_users(storage_root)
    user = _find_user(users, owner)
    if user is None:
        return _bad("Signup required")

    with OBJECT_LOCK:
        object_id = Objects.new_id()
        data_path, sidecar_path = Objects.get_path(object_id, storage_root)
        if os.path.exists(data_path) or os.path.exists(sidecar_path):
            return _bad("Object ID collision; retry")
        os.makedirs(os.path.dirname(data_path), exist_ok=True)
        metadata = {
            "object_id": object_id,
            "created_at": int(time.time()),
            "kind": "object",
            "owner_public_key_b64": owner,
            "current_version": 0,
            "rekey_required": False,
            "acl": {owner: ["info", "read", "write", "share", "delete", "audit"]},
            "expirations": {},
            "descriptors": {},
        }
        created = []
        try:
            with open(data_path, "xb"):
                pass
            created.append(data_path)
            with open(sidecar_path, "x", encoding="utf-8") as handle:
                created.append(sidecar_path)
                json.dump(metadata, handle, indent=2)
            _mutate_index(user["list_object_id"], storage_root, object_id, add=True)
        except Exception:
            for path in reversed(created):
                if os.path.exists(path):
                    os.unlink(path)
            raise
    return {"status": "ok", "object_id": object_id}


def _version_files(object_id, storage_root):
    data_path, _ = Objects.get_path(object_id, storage_root)
    return sorted(glob.glob(data_path + ".v*"))


def handle_delete(command, storage_root):
    assert isinstance(command, dict), "Command must be dictionary"
    object_id = command.get("object_id")
    caller = _caller(command)
    with SIGNUP_LOCK:
        users = _get_users(storage_root)
        owner_record = _find_user(users, caller)
        with OBJECT_LOCK:
            metadata, error = _load_object(object_id, storage_root, caller, "delete")
            if error is not None:
                return error
            removed = 0
            for path in _version_files(object_id, storage_root):
                removed += os.path.getsize(path)
                os.unlink(path)
            data_path, sidecar_path = Objects.get_path(object_id, storage_root)
            if os.path.exists(data_path):
                os.unlink(data_path)
            if os.path.exists(sidecar_path):
                os.unlink(sidecar_path)
            if owner_record is not None:
                _mutate_index(owner_record["list_object_id"], storage_root, object_id, add=False)
                owner_record["bytes_used"] = max(
                    0, int(owner_record.get("bytes_used") or 0) - removed
                )
                _write_users(storage_root, users)
            for record in users.values():
                if not isinstance(record, dict):
                    continue
                share_id = record.get("share_list_object_id")
                if Objects.is_valid_id(share_id):
                    _mutate_index(share_id, storage_root, object_id, add=False)
    return {"status": "ok", "object_id": object_id}


def decode_and_verify_command(data):
    command = utils.deserialize_command(data.decode("utf-8"))

    authenticator = command.get("authenticator")
    if not isinstance(authenticator, dict):
        raise ValueError("Missing or invalid authenticator")

    del command["authenticator"]

    public_key_bytes = command.get("public_key")
    if not isinstance(public_key_bytes, bytes) or len(public_key_bytes) != 32:
        raise ValueError("Invalid public key")

    command_bytes = utils.serialize_command(command).encode("utf-8")
    command_hash = hashlib.sha256(command_bytes).digest()
    public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
    if not crypto.verify_authenticator(command_hash, authenticator, public_key):
        raise ValueError("Invalid authenticator")

    command["authenticator"] = authenticator
    return command


HANDLERS = {
    "signup": handle_signup,
    "info": handle_info,
    "list": handle_list,
    "read": handle_read,
    "write": handle_write,
    "share": handle_share,
    "descriptor": handle_descriptor,
    "new": handle_new,
    "delete": handle_delete,
    "audit": handle_audit,
}


class ServerHandle:
    def __init__(self):
        self.ready = threading.Event()
        self.stop = threading.Event()
        self.port = None
        self.fingerprint = None
        self.thread = None
        self.error = None
        self.socket = None


def serve(config, handle=None):
    storage_root = config["storage_root"]
    bind_ip = config["bind_ip"]
    port = config["port"]
    os.makedirs(os.path.join(storage_root, "objects"), exist_ok=True)
    cert_path, key_path, fingerprint = tlsutil.ensure_certificate(storage_root)
    context = tlsutil.server_context(cert_path, key_path)

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((bind_ip, port))
    server_socket.listen(5)
    server_socket.settimeout(0.5)
    bound_port = server_socket.getsockname()[1]
    print(f"Server listening on {bind_ip}:{bound_port}")
    print(f"server_cert_sha256={fingerprint}")
    if handle is not None:
        handle.socket = server_socket
        handle.port = bound_port
        handle.fingerprint = fingerprint
        handle.ready.set()

    active_threads = []
    try:
        while handle is None or not handle.stop.is_set():
            try:
                conn, addr = server_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn = context.wrap_socket(conn, server_side=True)
            except ssl.SSLError as exc:
                print(f"TLS handshake failed from {addr}: {exc}")
                conn.close()
                continue
            print(f"Connection from {addr}")
            active_threads = [item for item in active_threads if item.is_alive()]
            if len(active_threads) >= THREAD_POOL_SIZE:
                active_threads[0].join()
                active_threads = active_threads[1:]
            client_thread = threading.Thread(
                target=handle_client,
                args=(conn, addr, storage_root),
                daemon=True,
            )
            client_thread.start()
            active_threads.append(client_thread)
    except KeyboardInterrupt:
        print("Shutting down server...")
    finally:
        server_socket.close()


def serve_background(config):
    handle = ServerHandle()

    def run():
        try:
            serve(config, handle)
        except Exception as exc:
            handle.error = exc
            handle.ready.set()

    handle.thread = threading.Thread(target=run, daemon=True)
    handle.thread.start()
    if not handle.ready.wait(10):
        raise TimeoutError("server did not start")
    if handle.error is not None:
        raise handle.error
    return handle


def main(config_path):
    """Main server entry point."""
    assert isinstance(config_path, str) and len(config_path) > 0, "Config path must be non-empty string"
    assert os.path.exists(config_path), f"Config file not found: {config_path}"
    config = utils.read_json(config_path)
    assert "storage_root" in config, "Config must contain storage_root"
    assert "bind_ip" in config, "Config must contain bind_ip"
    assert "port" in config, "Config must contain port"
    storage_root = config["storage_root"]
    bind_ip = config["bind_ip"]
    port = config["port"]
    assert isinstance(storage_root, str) and len(storage_root) > 0, "Storage root must be non-empty string"
    assert isinstance(bind_ip, str) and len(bind_ip) > 0, "Bind IP must be non-empty string"
    assert isinstance(port, int) and 0 <= port < 65536, "Port must be valid integer"
    if not os.path.isabs(storage_root):
        config["storage_root"] = os.path.abspath(os.path.join(os.path.dirname(config_path), storage_root))
    serve(config)


if __name__ == "__main__":
    import sys
    assert len(sys.argv) == 2, "Usage: python server.py <config_file>"
    main(sys.argv[1])
