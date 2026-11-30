# fa26cnt5410 project - utils.py

import json
import base64
import os
import tempfile
import time

from limits import MAX_MESSAGE_BYTES 

def read_json(filepath):
    assert os.path.exists(filepath), f"File not found: {filepath}"
    with open(filepath, 'r') as f:
        return json.load(f)

def write_json(filepath, data):
    assert isinstance(data, dict), "Data must be a dictionary"
    with open(filepath, 'w', encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def write_json_atomic(filepath, data):
    assert isinstance(data, dict), "Data must be a dictionary"
    directory = os.path.dirname(filepath) or "."
    os.makedirs(directory, exist_ok=True)
    descriptor, temp_path = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    replaced = False
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        for attempt in range(6):
            try:
                os.replace(temp_path, filepath)
                replaced = True
                return
            except PermissionError:
                if attempt == 5:
                    raise
                time.sleep(0.05 * (attempt + 1))
    finally:
        if not replaced and os.path.exists(temp_path):
            os.unlink(temp_path)

def bytes_to_b64(data):
    assert isinstance(data, bytes), "Input must be bytes"
    return base64.b64encode(data).decode('utf-8')

def b64_to_bytes(data):
    assert isinstance(data, str), "Input must be string"
    return base64.b64decode(data.encode('utf-8'), validate=True)


def serialize_command(command_dc):
    def _recurse_b64(value):
        if isinstance(value, dict):
            result = {}

            for key, item in value.items():
                if key.endswith("_b64"):
                    raise ValueError("Keys ending in _b64 are reserved")
                
                if isinstance(item, bytes):
                    result[f"{key}_b64"] = bytes_to_b64(item)
                else:
                    result[key] = _recurse_b64(item)

            return result

        if isinstance(value, list):
            return [_recurse_b64(item) for item in value]

        if isinstance(value, bytes):
            raise TypeError("Bytes must be stored under a dictionary key")

        return value
    
    command_dc_b64 = _recurse_b64(command_dc)
    return json.dumps(command_dc_b64, sort_keys=True, allow_nan=False)


def deserialize_command(text):
    def _decode_object(pairs):
        result = {}

        for key, value in pairs:
            if key.endswith("_b64"):
                key = key[:-4]

                if not isinstance(value, str):
                    raise ValueError("Base64 field must contain a string")
                value = b64_to_bytes(value)

            if key in result:
                raise ValueError("Duplicate or conflicting field")
            result[key] = value

        return result
    
    command = json.loads(text, object_pairs_hook=_decode_object)
    if not isinstance(command, dict):
        raise ValueError("Command must be a dictionary")

    return command





# strategy: prefix length to every message that ways we know how much to expect
def send_message(sock, payload):
    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")

    if not 1 <= len(payload) <= MAX_MESSAGE_BYTES:
        raise ValueError("Invalid message size")

    sock.sendall(len(payload).to_bytes(8, "big"))
    sock.sendall(payload)

def recv_message(sock):
    header = recv_exact(sock, 8, allow_eof=True)

    if header is None:
        return None

    size = int.from_bytes(header, "big")

    if not 1 <= size <= MAX_MESSAGE_BYTES:
        raise ValueError("Invalid message size")

    return recv_exact(sock, size)

def recv_exact(sock, size, allow_eof=False):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(min(size - len(result), 64 * 1024))

        if not chunk:
            if allow_eof and not result:
                return None
            raise ConnectionError("Connection closed during a message")

        result.extend(chunk)

    return bytes(result)


def _b64_length(size):
    return 4 * ((size + 2) // 3)


def _share_command(size):
    return {
        "cmd": "share",
        "object_id": "ab" * 16,
        "base_version": 2_000_000_000,
        "version": 2_000_000_001,
        "canonical": b"\x00" * size,
        "public_key": b"\x11" * 32,
        "rekeyed": True,
        "access_rights": "read",
        "recipient_public_key": b"\x44" * 32,
        "root": b"\x55" * 32,
        "signature": b"\x66" * 64,
        "expiration": 9_999_999_999,
        "block_size": 4096,
        "block_count": 2_000_000_000,
        "total_bytes": size,
        "authenticator": {
            "timestamp": 9_999_999_999,
            "nonce": b"\x22" * 16,
            "signature": b"\x33" * 64,
        },
    }


def _framed_length(size):
    return len(serialize_command(_share_command(size)).encode("utf-8"))


def largest_canonical_bytes():
    """Largest canonical blob whose share command still fits in one frame."""
    sample = 10_000_003  # 8 digits, same width as the ~25 MiB cap
    overhead = _framed_length(sample) - _b64_length(sample)
    budget = MAX_MESSAGE_BYTES - overhead
    size = (budget // 4) * 3
    while size > 0 and _b64_length(size) + overhead > MAX_MESSAGE_BYTES:
        size -= 1
    while size > 0 and _framed_length(size) > MAX_MESSAGE_BYTES:
        size -= 1
    while _framed_length(size + 1) <= MAX_MESSAGE_BYTES:
        size += 1
    return size


LARGEST_CANONICAL_BYTES = largest_canonical_bytes()