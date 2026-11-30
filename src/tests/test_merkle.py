import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "code"))

import hashlib

import merkle
from limits import BLOCK_SIZE, MAX_MESSAGE_BYTES
import utils


def test_empty_and_short_and_exact_block_shapes():
    object_id = b"\x11" * 16
    for payload in (b"", b"abc", b"x" * BLOCK_SIZE, b"y" * (BLOCK_SIZE + 10)):
        # The canonical encoder needs a real payload, so exercise the tree directly.
        data = payload if payload else b""
        tree = merkle.build_tree(object_id, 1, data if data else b"")
        assert tree["total_bytes"] == len(data if data else b"")
        assert tree["block_count"] == len(merkle.split_blocks(data if data else b""))
        for index, block in enumerate(tree["blocks"]):
            proof = merkle.proof_for_index(tree["levels"], index)
            assert merkle.verify_inclusion(
                object_id, 1, index, block, proof, tree["root"],
                tree["block_count"], tree["total_bytes"], tree["block_size"],
            )


def test_promotion_matches_expected_sides_for_many_widths():
    object_id = b"\x22" * 16
    data = bytes([index % 256 for index in range(2 * BLOCK_SIZE + 20)])
    tree = merkle.build_tree(object_id, 7, data)
    assert tree["block_count"] == 3
    assert tree["block_count"] & (tree["block_count"] - 1) != 0
    for index in range(tree["block_count"]):
        proof = merkle.proof_for_index(tree["levels"], index)
        assert [side for side, _ in proof] == merkle.expected_sides(tree["block_count"], index)
        assert merkle.verify_inclusion(
            object_id, 7, index, tree["blocks"][index], proof, tree["root"],
            tree["block_count"], tree["total_bytes"],
        )


def test_many_widths_round_trip():
    object_id = b"\x33" * 16
    for count in list(range(1, 33)) + [127, 128, 129]:
        data = bytes([7]) * count
        tree = merkle.build_tree(object_id, 3, data, block_size=1)
        assert tree["block_count"] == count
        for index in range(count):
            proof = merkle.proof_for_index(tree["levels"], index)
            assert [side for side, _ in proof] == merkle.expected_sides(count, index)
            assert merkle.verify_inclusion(
                object_id, 3, index, tree["blocks"][index], proof, tree["root"],
                count, count, block_size=1,
            )


def test_rejects_tamper_swap_truncation_and_cross_object():
    object_id = b"\x44" * 16
    other = b"\x55" * 16
    data = bytes(index % 251 for index in range(BLOCK_SIZE * 3 + 5))
    tree = merkle.build_tree(object_id, 2, data)
    index = 1
    proof = merkle.proof_for_index(tree["levels"], index)
    block = tree["blocks"][index]
    common = dict(
        root=tree["root"], block_count=tree["block_count"], total_bytes=tree["total_bytes"]
    )
    flipped = bytearray(block)
    flipped[0] ^= 0x01
    assert not merkle.verify_inclusion(object_id, 2, index, bytes(flipped), proof, **common)
    swapped = tree["blocks"][0]
    assert not merkle.verify_inclusion(object_id, 2, index, swapped, proof, **common)
    assert not merkle.verify_inclusion(object_id, 2, index, block[:-1], proof, **common)
    assert not merkle.verify_inclusion(other, 2, index, block, proof, **common)
    bad_proof = [("left", hashlib.sha256(b"nope").digest())] * len(proof)
    assert not merkle.verify_inclusion(object_id, 2, index, block, bad_proof, **common)
    assert not merkle.verify_inclusion(object_id, 2, index, block, proof[:-1], **common)


def test_canonical_round_trip_and_message_cap():
    payload = b"p" * 100
    headers = [{
        "recipient_public_key": b"\x01" * 32,
        "ephemeral_public_key": b"\x02" * 32,
        "nonce": b"\x03" * 12,
        "wrapped_cek": b"\x04" * 48,
    }]
    blob = merkle.encode_canonical(4, payload, headers)
    parsed = merkle.decode_canonical(blob)
    assert parsed["version"] == 4
    assert parsed["payload"] == payload
    assert parsed["headers"] == headers
    cap = utils.LARGEST_CANONICAL_BYTES
    assert utils._framed_length(cap) <= MAX_MESSAGE_BYTES
    assert utils._framed_length(cap + 1) > MAX_MESSAGE_BYTES
