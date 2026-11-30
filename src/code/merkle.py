# Canonical object versions and the SHA-256 Merkle tree over their blocks.

import hashlib

from limits import BLOCK_SIZE

MAGIC = b"secure-storage-version-v1\x00"
LEAF_PREFIX = b"secure-storage-leaf-v1\x00"
NODE_PREFIX = b"secure-storage-node-v1\x00"
DESCRIPTOR_PREFIX = b"secure-storage-descriptor-v1\x00"

HEADER_RECORD_LEN = 32 + 32 + 12 + 48
MIN_PAYLOAD_LEN = 12 + 16 + 64  # nonce + GCM tag + Ed25519 signature


def object_id_bytes(object_id):
    if not isinstance(object_id, str):
        raise ValueError("object id must be a hex string")
    try:
        raw = bytes.fromhex(object_id)
    except ValueError as exc:
        raise ValueError("object id must be a hex string") from exc
    if len(raw) != 16:
        raise ValueError("object id must be 16 bytes")
    return raw


def encode_canonical(version, payload, headers):
    if not isinstance(version, int) or not 0 <= version < 2**64:
        raise ValueError("invalid version")
    if not isinstance(payload, bytes) or len(payload) < MIN_PAYLOAD_LEN:
        raise ValueError("invalid payload")
    header_bytes = _encode_headers(headers)
    return (
        MAGIC
        + version.to_bytes(8, "big")
        + len(payload).to_bytes(4, "big")
        + payload
        + header_bytes
    )


def decode_canonical(blob):
    if not isinstance(blob, bytes) or not blob.startswith(MAGIC):
        raise ValueError("invalid canonical object")
    index = len(MAGIC)
    if len(blob) < index + 8 + 4:
        raise ValueError("truncated canonical object")
    version = int.from_bytes(blob[index:index + 8], "big")
    index += 8
    payload_len = int.from_bytes(blob[index:index + 4], "big")
    index += 4
    if payload_len < MIN_PAYLOAD_LEN or index + payload_len > len(blob):
        raise ValueError("invalid payload length")
    payload = blob[index:index + payload_len]
    index += payload_len
    headers = _decode_headers(blob[index:])
    return {"version": version, "payload": payload, "headers": headers}


def _encode_headers(headers):
    if not isinstance(headers, list) or len(headers) > 2**32:
        raise ValueError("invalid headers")
    records = []
    for header in headers:
        if not isinstance(header, dict):
            raise ValueError("invalid header")
        recipient = header.get("recipient_public_key")
        ephemeral = header.get("ephemeral_public_key")
        nonce = header.get("nonce")
        wrapped = header.get("wrapped_cek")
        if (not isinstance(recipient, bytes) or len(recipient) != 32
                or not isinstance(ephemeral, bytes) or len(ephemeral) != 32
                or not isinstance(nonce, bytes) or len(nonce) != 12
                or not isinstance(wrapped, bytes) or len(wrapped) != 48):
            raise ValueError("invalid header")
        records.append(recipient + ephemeral + nonce + wrapped)
    records.sort()
    return len(records).to_bytes(4, "big") + b"".join(records)


def _decode_headers(blob):
    if len(blob) < 4:
        raise ValueError("truncated headers")
    count = int.from_bytes(blob[:4], "big")
    body = blob[4:]
    if count < 1 or len(body) != count * HEADER_RECORD_LEN:
        raise ValueError("invalid headers")
    headers = []
    for offset in range(0, len(body), HEADER_RECORD_LEN):
        record = body[offset:offset + HEADER_RECORD_LEN]
        headers.append({
            "recipient_public_key": record[:32],
            "ephemeral_public_key": record[32:64],
            "nonce": record[64:76],
            "wrapped_cek": record[76:124],
        })
    return headers


def split_blocks(data, block_size=BLOCK_SIZE):
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if block_size <= 0:
        raise ValueError("invalid block size")
    if len(data) == 0:
        return [b""]
    return [data[i:i + block_size] for i in range(0, len(data), block_size)]


def expected_block_length(index, block_count, total_bytes, block_size=BLOCK_SIZE):
    if index < 0 or index >= block_count:
        return None
    if total_bytes == 0:
        return 0 if block_count == 1 and index == 0 else None
    if block_count != (total_bytes + block_size - 1) // block_size:
        return None
    full, remainder = divmod(total_bytes, block_size)
    if remainder == 0:
        return block_size
    if index < full:
        return block_size
    if index == full:
        return remainder
    return None


def leaf_hash(object_id, version, index, block):
    if len(object_id) != 16:
        raise ValueError("object id must be 16 bytes")
    digest = hashlib.sha256()
    digest.update(LEAF_PREFIX)
    digest.update(object_id)
    digest.update(version.to_bytes(8, "big"))
    digest.update(index.to_bytes(8, "big"))
    digest.update(len(block).to_bytes(4, "big"))
    digest.update(block)
    return digest.digest()


def parent_hash(left, right):
    if len(left) != 32 or len(right) != 32:
        raise ValueError("invalid child hash")
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def build_levels(object_id, version, blocks):
    if not blocks:
        raise ValueError("empty tree")
    leaves = [
        leaf_hash(object_id, version, index, block)
        for index, block in enumerate(blocks)
    ]
    levels = [leaves]
    current = leaves
    while len(current) > 1:
        parent = []
        index = 0
        while index < len(current):
            if index + 1 < len(current):
                parent.append(parent_hash(current[index], current[index + 1]))
                index += 2
            else:
                parent.append(current[index])
                index += 1
        levels.append(parent)
        current = parent
    return levels


def build_tree(object_id, version, data, block_size=BLOCK_SIZE):
    blocks = split_blocks(data, block_size)
    levels = build_levels(object_id, version, blocks)
    return {
        "root": levels[-1][0],
        "block_size": block_size,
        "block_count": len(blocks),
        "total_bytes": len(data),
        "levels": levels,
        "blocks": blocks,
    }


def proof_for_index(levels, index):
    proof = []
    cursor = index
    for level in levels[:-1]:
        if cursor % 2 == 0:
            if cursor + 1 < len(level):
                proof.append(("right", level[cursor + 1]))
        else:
            proof.append(("left", level[cursor - 1]))
        cursor //= 2
    return proof


def expected_sides(block_count, index):
    if index < 0 or index >= block_count:
        raise ValueError("index out of range")
    sides = []
    cursor = index
    level_len = block_count
    while level_len > 1:
        if cursor % 2 == 0:
            if cursor + 1 < level_len:
                sides.append("right")
        else:
            sides.append("left")
        cursor //= 2
        level_len = (level_len + 1) // 2
    return sides


def verify_inclusion(object_id, version, index, block, siblings, root,
                     block_count, total_bytes, block_size=BLOCK_SIZE):
    if not isinstance(index, int) or isinstance(index, bool):
        return False
    if not isinstance(block, bytes) or not isinstance(root, bytes) or len(root) != 32:
        return False
    expected_len = expected_block_length(index, block_count, total_bytes, block_size)
    if expected_len is None or len(block) != expected_len:
        return False
    try:
        sides = expected_sides(block_count, index)
        digest = leaf_hash(object_id, version, index, block)
    except (ValueError, TypeError):
        return False
    if len(siblings) != len(sides):
        return False
    for side, sibling in zip(sides, siblings):
        if isinstance(sibling, dict):
            got_side = sibling.get("side")
            sib_hash = sibling.get("hash")
        elif isinstance(sibling, (tuple, list)) and len(sibling) == 2:
            got_side, sib_hash = sibling
        else:
            return False
        if got_side != side or not isinstance(sib_hash, bytes) or len(sib_hash) != 32:
            return False
        if side == "left":
            digest = parent_hash(sib_hash, digest)
        elif side == "right":
            digest = parent_hash(digest, sib_hash)
        else:
            return False
    return digest == root


def descriptor_message(object_id, version, root, block_size, block_count,
                       total_bytes, recipient_signing_key, expiration):
    if (len(object_id) != 16 or len(root) != 32
            or len(recipient_signing_key) != 32):
        raise ValueError("invalid descriptor field length")
    if not 0 <= version < 2**64 or not 0 <= expiration < 2**64:
        raise ValueError("invalid descriptor integer")
    if not 0 < block_size < 2**32 or not 0 <= block_count < 2**64:
        raise ValueError("invalid descriptor shape")
    if not 0 <= total_bytes < 2**64:
        raise ValueError("invalid descriptor length")
    return (
        DESCRIPTOR_PREFIX
        + object_id
        + version.to_bytes(8, "big")
        + root
        + block_size.to_bytes(4, "big")
        + block_count.to_bytes(8, "big")
        + total_bytes.to_bytes(8, "big")
        + recipient_signing_key
        + int(expiration).to_bytes(8, "big")
    )


def logical_audit_bytes(proofs):
    total = 0
    for proof in proofs:
        block = proof["block"]
        siblings = proof["siblings"]
        total += len(block) + 32 * len(siblings)
    return total
