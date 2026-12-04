# fa26cnt5410 project - client.py

import hashlib
import os
import socket
import sys
import secrets
import getpass
import random

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import crypto
import merkle
import tlsutil
import utils
from checkpoint import CheckpointStore
from limits import MAX_SAMPLE
from scheduler import AuditLog, AuditScheduler, audit_log_path_for


def load_config(config_path):
    """Load client configuration."""
    assert isinstance(config_path, str) and len(config_path) > 0, "Config path must be non-empty string"
    if os.path.exists(config_path):
        return utils.read_json(config_path)
    return {}


def save_config(config_path, config):
    """Save client configuration."""
    assert isinstance(config_path, str) and len(config_path) > 0, "Config path must be non-empty string"
    assert isinstance(config, dict), "Config must be dictionary"
    utils.write_json(config_path, config)


def get_keypair_from_config(config):
    """
    Derive the signing and encryption key pairs from the configured password.
    A missing password is prompted for and is not written back.
    """
    assert isinstance(config, dict), "Config must be dictionary"

    username = config.get("username")
    if not username:
        username = input("Enter username: ")
        assert isinstance(username, str) and len(username) > 0, "Username must be non-empty string"
        config["username"] = username

    password = config.get("password")
    if not password:
        password = getpass.getpass("Enter password: ")
        assert password, "Password must be non-empty string"

    salt = config.get("salt")
    if not salt:
        salt = utils.bytes_to_b64(secrets.token_bytes(16))
        config["salt"] = salt
    else:
        assert isinstance(salt, str), "Salt must be string if present"

    iterations = int(config.get("kdf_iterations", 100000))
    signing_key, encryption_key = crypto.get_keypair(username, password, salt, iterations=iterations)
    return signing_key, encryption_key


def checkpoint_path_for(config, config_path):
    configured = config.get("checkpoint_path")
    if isinstance(configured, str) and configured:
        if config_path and not os.path.isabs(configured):
            return os.path.join(os.path.dirname(os.path.abspath(config_path)), configured)
        return configured
    username = config.get("username") or "client"
    if config_path:
        return os.path.join(os.path.dirname(os.path.abspath(config_path)), f"{username}-checkpoints.json")
    return f"{username}-checkpoints.json"


def send_command(sock, command_dict, signing_key):
    """
    Send a command dictionary as JSON and receive response.
    Commands always include a fresh authenticator (produced using signing_key).
    """
    assert isinstance(sock, socket.socket), "Socket must be socket object"
    assert isinstance(command_dict, dict), "Command must be dictionary"

    if "authenticator" in command_dict:
        del command_dict["authenticator"]

    command_dict["public_key"] = signing_key.public_key().public_bytes_raw()
    command_bytes = utils.serialize_command(command_dict).encode("utf-8")
    command_hash_bytes = hashlib.sha256(command_bytes).digest()
    command_dict["authenticator"] = crypto.create_authenticator(command_hash_bytes, signing_key)

    serialized_bytes = utils.serialize_command(command_dict).encode("utf-8")
    try:
        utils.send_message(sock, serialized_bytes)
        response_data = utils.recv_message(sock)
        if response_data is None:
            raise ConnectionError("Server closed without a response")
        sock.last_response_bytes = len(response_data)
        return utils.deserialize_command(response_data.decode("utf-8"))
    except socket.timeout as exc:
        return {"status": "timeout", "message": f"Communication error: {exc}"}
    except Exception as exc:
        return {"status": "error", "message": f"Communication error: {exc}"}


def _as_timeout(response):
    if response.get("status") == "timeout":
        return response
    message = str(response.get("message") or "")
    if message.startswith("Communication error"):
        return {"status": "timeout", "message": message}
    return response


class ClientSession:
    def __init__(self, config, config_path=None):
        self.config = config
        self.config_path = config_path
        self.signing_key, self.encryption_key = get_keypair_from_config(config)
        self.checkpoint = CheckpointStore(checkpoint_path_for(config, config_path))
        self.sock = None
        self.timeout = float(config.get("timeout_seconds", 60))
        self.last_response_bytes = None

    def connect(self):
        server_ip = self.config.get("server_ip", "127.0.0.1")
        server_port = int(self.config.get("server_port", 8282))
        raw = socket.create_connection((server_ip, server_port), timeout=self.timeout)
        self.sock = tlsutil.client_context().wrap_socket(raw, server_hostname="localhost")
        self.sock.settimeout(self.timeout)
        peer = self.sock.getpeercert(binary_form=True)
        fingerprint = hashlib.sha256(peer).hexdigest()
        expected = self.config.get("server_cert_sha256")
        if not isinstance(expected, str) or fingerprint.lower() != expected.lower():
            self.close()
            raise ConnectionError(
                f"server certificate fingerprint mismatch (got {fingerprint})"
            )
        if self.sock.version() != "TLSv1.3":
            self.close()
            raise ConnectionError("server did not negotiate TLS 1.3")

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def public_keys(self):
        return {
            "signing_public_key_b64": utils.bytes_to_b64(
                self.signing_key.public_key().public_bytes_raw()
            ),
            "encryption_public_key_b64": utils.bytes_to_b64(
                self.encryption_key.public_key().public_bytes_raw()
            ),
        }

    def _send(self, command):
        response = send_command(self.sock, command, self.signing_key)
        self.last_response_bytes = getattr(self.sock, "last_response_bytes", None)
        return response

    def signup(self):
        response = self._send({
            "cmd": "signup",
            "username": self.config["username"],
            "encryption_public_key": self.encryption_key.public_key().public_bytes_raw(),
        })
        if response.get("status") == "ok":
            self.config["list_object_id"] = response["list_object_id"]
            self.config["share_list_object_id"] = response["share_list_object_id"]
        return response

    def list_objects(self):
        list_object_id = self.config.get("list_object_id")
        if not list_object_id:
            return {"status": "error", "message": "No list object ID; signup first"}
        return self._send({"cmd": "list", "object_id": list_object_id})

    def info(self, object_id):
        return self._send({"cmd": "info", "object_id": object_id})

    def new_object(self):
        return self._send({"cmd": "new"})

    def _matches(self, object_id, canonical, descriptor):
        try:
            parsed = merkle.decode_canonical(canonical)
            tree = merkle.build_tree(merkle.object_id_bytes(object_id), descriptor["version"], canonical)
        except (ValueError, TypeError, KeyError):
            return False
        return (
            parsed["version"] == descriptor["version"]
            and len(canonical) == descriptor["total_bytes"]
            and tree["block_count"] == descriptor["block_count"]
            and tree["block_size"] == descriptor["block_size"]
            and tree["root"] == utils.b64_to_bytes(descriptor["root_b64"])
        )

    def _decrypt(self, object_id, canonical, descriptor):
        try:
            parsed = merkle.decode_canonical(canonical)
            object_raw = merkle.object_id_bytes(object_id)
        except (ValueError, TypeError):
            return None, "invalid canonical object"
        if descriptor and descriptor.get("owner_signing_key_b64"):
            owner_key = Ed25519PublicKey.from_public_bytes(
                utils.b64_to_bytes(descriptor["owner_signing_key_b64"])
            )
        else:
            owner_key = self.signing_key.public_key()
        cek = None
        if descriptor and descriptor.get("cek_b64"):
            cek = utils.b64_to_bytes(descriptor["cek_b64"])
        if cek is None:
            cek, message = crypto.unwrap_cek(object_raw, parsed["headers"], self.encryption_key)
            if cek is None:
                return None, message
        return crypto.decrypt_verify(object_raw, parsed["payload"], cek, owner_key)

    def _resolve_pending(self, object_id):
        pending = self.checkpoint.pending(object_id)
        if not pending:
            return
        response = _as_timeout(self._send({
            "cmd": "read",
            "object_id": object_id,
            "version": pending["version"],
        }))
        if response.get("status") == "timeout":
            return
        if response.get("status") == "ok" and self._matches(object_id, response.get("canonical", b""), pending):
            self.checkpoint.commit(object_id, pending)
            return
        info = _as_timeout(self.info(object_id))
        if info.get("status") != "ok":
            return
        current_version = int(info["info"].get("current_version") or 0)
        if current_version < pending["version"]:
            self.checkpoint.clear_pending(object_id)

    def _upload(self, object_id, data, recipients, cek, base_version, rekeyed, command_name,
                extra=None, sign_for=None, expiration=0):
        version = base_version + 1
        object_raw = merkle.object_id_bytes(object_id)
        payload, cek = crypto.sign_encrypt(object_raw, data, self.signing_key, cek=cek)
        wrap_keys = [self.encryption_key.public_key()]
        for recipient in recipients:
            raw = utils.b64_to_bytes(recipient["encryption_public_key_b64"])
            wrap_keys.append(x25519.X25519PublicKey.from_public_bytes(raw))
        canonical = merkle.encode_canonical(
            version, payload, crypto.wrap_cek(object_raw, cek, wrap_keys)
        )
        if len(canonical) > utils.LARGEST_CANONICAL_BYTES:
            return {"status": "error", "message": "object too large"}
        tree = merkle.build_tree(object_raw, version, canonical)
        descriptor = {
            "version": version,
            "root_b64": utils.bytes_to_b64(tree["root"]),
            "block_size": tree["block_size"],
            "block_count": tree["block_count"],
            "total_bytes": tree["total_bytes"],
            "cek_b64": utils.bytes_to_b64(cek),
            "owner_signing_key_b64": utils.bytes_to_b64(
                self.signing_key.public_key().public_bytes_raw()
            ),
            "role": "owner",
            "recipients": recipients,
            "rekey_required": False,
        }
        command = {
            "cmd": command_name,
            "object_id": object_id,
            "base_version": base_version,
            "version": version,
            "canonical": canonical,
            "rekeyed": bool(rekeyed),
        }
        if extra:
            command.update(extra)
        if sign_for is not None:
            message = merkle.descriptor_message(
                object_raw, version, tree["root"], tree["block_size"], tree["block_count"],
                tree["total_bytes"], sign_for, expiration,
            )
            command["root"] = tree["root"]
            command["block_size"] = tree["block_size"]
            command["block_count"] = tree["block_count"]
            command["total_bytes"] = tree["total_bytes"]
            command["signature"] = crypto.sign_descriptor(message, self.signing_key)
            command["expiration"] = expiration
        self.checkpoint.set_pending(object_id, descriptor)
        response = _as_timeout(self._send(command))
        if response.get("status") == "ok":
            self.checkpoint.commit(object_id, descriptor)
            response["version"] = version
            return response
        if response.get("status") == "timeout":
            return {
                "status": "timeout",
                "message": "pending write",
                "pending_version": version,
            }
        self.checkpoint.clear_pending(object_id)
        return response

    def write(self, object_id, data):
        if not isinstance(data, bytes):
            return {"status": "error", "message": "data must be bytes"}
        self._resolve_pending(object_id)
        current = self.checkpoint.current(object_id)
        recipients = [] if not current else list(current.get("recipients") or [])
        rekey = bool(current and current.get("rekey_required"))
        if current and current.get("cek_b64") and not rekey:
            cek = utils.b64_to_bytes(current["cek_b64"])
        else:
            cek = AESGCM.generate_key(bit_length=256)
        base_version = 0 if not current else current["version"]
        return self._upload(
            object_id, data, recipients, cek, base_version, rekey, "write"
        )

    def read(self, object_id):
        self._resolve_pending(object_id)
        current = self.checkpoint.current(object_id)
        command = {"cmd": "read", "object_id": object_id}
        if current:
            command["version"] = current["version"]
        response = _as_timeout(self._send(command))
        if response.get("status") != "ok":
            return response
        canonical = response.get("canonical")
        if not isinstance(canonical, bytes):
            return {"status": "invalid_proof", "message": "missing object bytes"}
        fresh = current is not None
        if current and (
            response.get("version") != current["version"]
            or not self._matches(object_id, canonical, current)
        ):
            return {"status": "invalid_proof", "message": "full read did not match the checkpoint"}
        data, message = self._decrypt(object_id, canonical, current)
        if data is None:
            return {"status": "invalid_proof", "message": message}
        return {
            "status": "ok",
            "data": data,
            "version": response.get("version"),
            "fresh": fresh,
            "canonical_bytes": len(canonical),
        }

    def audit(self, object_id):
        self._resolve_pending(object_id)
        current = self.checkpoint.current(object_id)
        if not current:
            return {"status": "error", "message": "no trusted checkpoint"}
        block_count = current["block_count"]
        sample_size = min(MAX_SAMPLE, block_count)
        indices = sorted(random.SystemRandom().sample(range(block_count), sample_size))
        request_id = secrets.token_bytes(16)
        response = _as_timeout(self._send({
            "cmd": "audit",
            "object_id": object_id,
            "version": current["version"],
            "indices": indices,
            "request_id": request_id,
        }))
        if response.get("status") == "timeout":
            return response
        if response.get("status") != "ok":
            if response.get("code") == "unavailable":
                return {"status": "unavailable", "message": response.get("message")}
            return {"status": "invalid_proof", "message": response.get("message", "invalid audit response")}
        return verify_audit_response(object_id, current, indices, request_id, response)

    def share(self, username, object_id, access_rights, expiration):
        self._resolve_pending(object_id)
        current = self.checkpoint.current(object_id)
        if not current or current.get("role") != "owner":
            return {"status": "error", "message": "only the owner can share"}
        trusted = self.config.get("trusted_users", {}).get(username)
        if not isinstance(trusted, dict):
            return {"status": "error", "message": "recipient is not in the local trust store"}
        try:
            recipient_signing = utils.b64_to_bytes(trusted["signing_public_key_b64"])
        except (KeyError, ValueError, TypeError):
            return {"status": "error", "message": "trusted recipient keys are incomplete"}

        if access_rights == "revoke":
            response = _as_timeout(self._send({
                "cmd": "share",
                "object_id": object_id,
                "access_rights": "revoke",
                "recipient_public_key": recipient_signing,
                "expiration": 0,
            }))
            if response.get("status") == "ok":
                current["recipients"] = [
                    item for item in (current.get("recipients") or [])
                    if item.get("username") != username
                ]
                current["rekey_required"] = True
                self.checkpoint.commit(object_id, current)
            return response
        if access_rights != "read":
            return {"status": "error", "message": "only read grants are supported"}
        try:
            expiration = int(expiration)
        except (TypeError, ValueError):
            return {"status": "error", "message": "expiration must be a unix timestamp"}

        downloaded = self.read(object_id)
        if downloaded.get("status") != "ok":
            return downloaded
        current = self.checkpoint.current(object_id)
        recipients = [
            item for item in (current.get("recipients") or [])
            if item.get("username") != username
        ]
        recipients.append({
            "username": username,
            "signing_public_key_b64": trusted["signing_public_key_b64"],
            "encryption_public_key_b64": trusted["encryption_public_key_b64"],
        })
        rekey = bool(current.get("rekey_required"))
        if current.get("cek_b64") and not rekey:
            cek = utils.b64_to_bytes(current["cek_b64"])
        else:
            cek = AESGCM.generate_key(bit_length=256)
        return self._upload(
            object_id,
            downloaded["data"],
            recipients,
            cek,
            current["version"],
            rekey,
            "share",
            extra={
                "access_rights": "read",
                "recipient_public_key": recipient_signing,
            },
            sign_for=recipient_signing,
            expiration=expiration,
        )

    def pin(self, object_id, owner_username):
        owner = self.config.get("trusted_owners", {}).get(owner_username)
        if not isinstance(owner, dict) or "signing_public_key_b64" not in owner:
            return {"status": "error", "message": "owner key is not in the local trust store"}
        response = _as_timeout(self._send({"cmd": "descriptor", "object_id": object_id}))
        if response.get("status") != "ok":
            return response
        descriptor = response.get("descriptor")
        if not isinstance(descriptor, dict):
            return {"status": "error", "message": "missing descriptor"}
        if utils.bytes_to_b64(descriptor.get("owner_public_key", b"")) != owner["signing_public_key_b64"]:
            return {"status": "error", "message": "owner key mismatch"}
        my_signing = self.public_keys()["signing_public_key_b64"]
        if utils.bytes_to_b64(descriptor.get("recipient_public_key", b"")) != my_signing:
            return {"status": "error", "message": "descriptor is for a different recipient"}
        try:
            message = merkle.descriptor_message(
                merkle.object_id_bytes(object_id),
                descriptor["version"],
                descriptor["root"],
                descriptor["block_size"],
                descriptor["block_count"],
                descriptor["total_bytes"],
                descriptor["recipient_public_key"],
                descriptor["expiration"],
            )
            owner_key = Ed25519PublicKey.from_public_bytes(
                utils.b64_to_bytes(owner["signing_public_key_b64"])
            )
            signature = descriptor["signature"]
        except (ValueError, KeyError, TypeError) as exc:
            return {"status": "error", "message": f"invalid descriptor: {exc}"}
        if not crypto.verify_descriptor(message, signature, owner_key):
            return {"status": "error", "message": "invalid descriptor signature"}
        saved = {
            "version": descriptor["version"],
            "root_b64": utils.bytes_to_b64(descriptor["root"]),
            "block_size": descriptor["block_size"],
            "block_count": descriptor["block_count"],
            "total_bytes": descriptor["total_bytes"],
            "cek_b64": None,
            "owner_signing_key_b64": owner["signing_public_key_b64"],
            "role": "recipient",
            "recipients": [],
            "rekey_required": False,
        }
        self.checkpoint.commit(object_id, saved)
        return {"status": "ok", "object_id": object_id, "version": saved["version"]}

    def delete(self, object_id):
        response = _as_timeout(self._send({"cmd": "delete", "object_id": object_id}))
        if response.get("status") == "ok":
            self.checkpoint.delete(object_id)
        return response


def verify_audit_response(object_id, checkpoint, indices, request_id, response):
    if response.get("request_id") != request_id or response.get("version") != checkpoint["version"]:
        return {"status": "invalid_proof", "message": "audit response does not match the request"}
    proofs = response.get("proofs")
    if not isinstance(proofs, list):
        return {"status": "invalid_proof", "message": "missing proofs"}
    found = {}
    for proof in proofs:
        if not isinstance(proof, dict):
            return {"status": "invalid_proof", "message": "malformed proof"}
        index = proof.get("index")
        if index in found or not isinstance(index, int):
            return {"status": "invalid_proof", "message": "duplicate or invalid index"}
        found[index] = proof
    if set(found) != set(indices):
        return {"status": "invalid_proof", "message": "sample coverage mismatch"}
    try:
        object_raw = merkle.object_id_bytes(object_id)
        root = utils.b64_to_bytes(checkpoint["root_b64"])
    except (ValueError, TypeError):
        return {"status": "invalid_proof", "message": "invalid checkpoint"}
    for index in indices:
        proof = found[index]
        if not merkle.verify_inclusion(
            object_raw,
            checkpoint["version"],
            index,
            proof.get("block"),
            proof.get("siblings"),
            root,
            checkpoint["block_count"],
            checkpoint["total_bytes"],
            checkpoint["block_size"],
        ):
            return {"status": "invalid_proof", "message": f"bad proof for block {index}"}
    return {
        "status": "verified",
        "version": checkpoint["version"],
        "sample_size": len(indices),
        "block_count": checkpoint["block_count"],
        "logical_bytes": merkle.logical_audit_bytes(proofs),
    }


def _print_response(command, response):
    status = response.get("status")
    if command == "new" and status == "ok":
        print(response["object_id"])
    elif command == "read" and status == "ok":
        data = response.get("data", b"")
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.write(b"\n")
        freshness = "pinned" if response.get("fresh") else "unpinned"
        print(f"read successful ({freshness}, version {response.get('version')})", file=sys.stderr)
    elif command == "audit" and status == "verified":
        print(
            f"audit verified version {response.get('version')} "
            f"sample {response.get('sample_size')} logical_bytes {response.get('logical_bytes')}"
        )
    elif command == "list" and status == "ok":
        print("owned:", ", ".join(response.get("owned") or []) or "(none)")
        print("shared:", ", ".join(response.get("shared") or []) or "(none)")
    elif command == "info" and status == "ok":
        print(json_info(response.get("info")))
    elif status == "ok":
        print(f"{command} successful")
    else:
        print(f"{command} failed: {response.get('message') or status}")


def json_info(info):
    if not isinstance(info, dict):
        return str(info)
    lines = [f"{key}: {info[key]}" for key in sorted(info)]
    return "\n".join(lines)


def _parse_watch_args(args):
    """Parse: <object_id> [<object_id> ...] [--mean-seconds S] [--count K]."""
    object_ids = []
    mean_seconds = 60.0
    count = None
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in ("--mean-seconds", "--count"):
            assert index + 1 < len(args), f"{arg} needs a value"
            value = args[index + 1]
            if arg == "--mean-seconds":
                mean_seconds = float(value)
                assert mean_seconds > 0, "--mean-seconds must be positive"
            else:
                count = int(value)
                assert count > 0, "--count must be positive"
            index += 2
        else:
            object_ids.append(arg)
            index += 1
    assert object_ids, "Usage: audit-watch <object_id> [...] [--mean-seconds S] [--count K]"
    return object_ids, mean_seconds, count


def _format_record(record):
    line = (
        f"{record['timestamp']} {record['object_id']} v{record['version']} "
        f"{record['status']}"
    )
    if record["status"] == "verified":
        line += f" sample {record['sample_size']}/{record['block_count']}"
    elif record.get("message"):
        line += f" ({record['message']})"
    return line


def _audit_watch(session, args, config, config_path):
    object_ids, mean_seconds, count = _parse_watch_args(args)
    log = AuditLog(audit_log_path_for(config, session.checkpoint.path, config_path))
    scheduler = AuditScheduler(
        session, object_ids, mean_seconds, log, max_audits=count,
        on_result=lambda record: print(_format_record(record), flush=True),
    )
    print(
        f"auditing {len(object_ids)} object(s), mean interval {mean_seconds:g}s, "
        f"log {log.path}",
        file=sys.stderr,
    )
    try:
        summary = scheduler.run()
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)
        return
    counts = ", ".join(f"{key}={value}" for key, value in summary["counts"].items() if value)
    print(f"audit-watch finished after {summary['audits']} audit(s): {counts or 'none'}")
    if summary["stopped_on_failure"]:
        print("audit-watch stopped: a proof failed verification")


def _print_audit_log(config, config_path, object_id=None):
    checkpoint_path = checkpoint_path_for(config, config_path)
    log = AuditLog(audit_log_path_for(config, checkpoint_path, config_path))
    records = log.records(object_id)
    if not records:
        print("no audit records")
        return
    for record in records:
        print(_format_record(record))


def main(config_path):
    """Main client entry point."""
    assert isinstance(config_path, str) and len(config_path) > 0, "Config path must be non-empty string"
    config = load_config(config_path)
    assert len(sys.argv) >= 3, "Usage: python client.py <config_file> <command> [args...]"
    command = sys.argv[2]

    session = ClientSession(config, config_path)
    if config_path:
        save_config(config_path, config)

    if command == "public-keys":
        keys = session.public_keys()
        print(f"signing_public_key_b64: {keys['signing_public_key_b64']}")
        print(f"encryption_public_key_b64: {keys['encryption_public_key_b64']}")
        return
    if command == "audit-log":
        _print_audit_log(config, config_path, sys.argv[3] if len(sys.argv) >= 4 else None)
        return

    server_ip = config.get("server_ip", "127.0.0.1")
    server_port = int(config.get("server_port", 8282))
    assert isinstance(server_ip, str) and len(server_ip) > 0, "Server IP must be non-empty string"
    assert 0 < server_port < 65536, "Server port must be valid integer"
    try:
        session.connect()
        print(f"Connected to server at {server_ip}:{server_port}", file=sys.stderr)
    except Exception as exc:
        print(f"Failed to connect to server: {exc}")
        return

    try:
        if command == "signup":
            response = session.signup()
            if response.get("status") == "ok" and config_path:
                save_config(config_path, config)
        elif command == "list":
            response = session.list_objects()
        elif command == "info":
            assert len(sys.argv) >= 4, "Usage: info <object_id>"
            response = session.info(sys.argv[3])
        elif command == "new":
            response = session.new_object()
        elif command == "read":
            assert len(sys.argv) >= 4, "Usage: read <object_id>"
            response = session.read(sys.argv[3])
        elif command == "write":
            assert len(sys.argv) >= 4, "Usage: write <object_id> [data]"
            # Missing data (or an empty string) stores an empty object. PowerShell
            # drops "" from argv, so `write <object_id>` with no third arg is the
            # portable empty-write form.
            payload = sys.argv[4].encode("utf-8") if len(sys.argv) >= 5 else b""
            response = session.write(sys.argv[3], payload)
        elif command == "write-file":
            assert len(sys.argv) >= 5, "Usage: write-file <object_id> <path>"
            with open(sys.argv[4], "rb") as handle:
                payload = handle.read()
            response = session.write(sys.argv[3], payload)
        elif command == "share":
            assert len(sys.argv) >= 7, "Usage: share <username> <object_id> <read|revoke> <expiration>"
            response = session.share(sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6])
        elif command == "pin":
            assert len(sys.argv) >= 5, "Usage: pin <object_id> <owner_username>"
            response = session.pin(sys.argv[3], sys.argv[4])
        elif command == "audit":
            assert len(sys.argv) >= 4, "Usage: audit <object_id>"
            response = session.audit(sys.argv[3])
        elif command == "audit-watch":
            _audit_watch(session, sys.argv[3:], config, config_path)
            return
        elif command == "delete":
            assert len(sys.argv) >= 4, "Usage: delete <object_id>"
            response = session.delete(sys.argv[3])
        else:
            print(f"Unknown command: {command}")
            return
        _print_response(command, response)
    finally:
        session.close()


if __name__ == "__main__":
    assert len(sys.argv) >= 2, "Usage: python client.py <config_file> <command>"
    main(sys.argv[1])
