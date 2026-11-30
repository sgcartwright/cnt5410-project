import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "code"))

import crypto


def test_empty_and_round_trip_and_bad_tag():
    import utils
    salt = utils.bytes_to_b64(b"s" * 16)
    signing, encryption = crypto.get_keypair("alice", "correct horse", salt, iterations=1000)
    object_id = b"\x08" * 16
    for plaintext in (b"", b"hello object"):
        payload, cek = crypto.sign_encrypt(object_id, plaintext, signing)
        headers = crypto.wrap_cek(object_id, cek, [encryption.public_key()])
        opened, message = crypto.unwrap_cek(object_id, headers, encryption)
        assert message == "ok"
        data, status = crypto.decrypt_verify(object_id, payload, opened, signing.public_key())
        assert status == "ok"
        assert data == plaintext
    payload, cek = crypto.sign_encrypt(object_id, b"hello object", signing)
    tampered = bytearray(payload)
    tampered[-1] ^= 0x01
    data, status = crypto.decrypt_verify(object_id, bytes(tampered), cek, signing.public_key())
    assert data is None
    assert status == "invalid tag!"


def test_descriptor_signature_and_authenticator():
    import utils
    salt = utils.bytes_to_b64(b"t" * 16)
    signing, _ = crypto.get_keypair("alice", "correct horse", salt, iterations=1000)
    message = b"secure-storage-descriptor-v1\x00" + b"m" * 40
    signature = crypto.sign_descriptor(message, signing)
    assert crypto.verify_descriptor(message, signature, signing.public_key())
    assert not crypto.verify_descriptor(message + b"x", signature, signing.public_key())
    command_hash = b"h" * 32
    authenticator = crypto.create_authenticator(command_hash, signing)
    assert crypto.verify_authenticator(command_hash, authenticator, signing.public_key())
    authenticator["timestamp"] -= 10_000
    assert not crypto.verify_authenticator(command_hash, authenticator, signing.public_key())
