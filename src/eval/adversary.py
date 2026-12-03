"""Response faults for local audit experiments.

A lost ciphertext block cannot feasibly be reconstructed from its leaf hash or
replaced with different bytes that match the SHA-256 commitment. The fixture
keeps the file intact to obtain the original sibling hashes. It alters only the
response when the challenge intersects a lost set chosen before the request.
"""
from contextlib import contextmanager
import random
import time
from unittest.mock import patch

import server


class CachedHashAdversary:
    def __init__(self, object_id, version, block_count, strategy, *, seed,
                 donor=None, stall_seconds=2):
        if strategy not in {"garbage", "omit", "refuse", "rollback", "substitute", "stall"}:
            raise ValueError(f"unknown strategy {strategy!r}")
        if strategy == "rollback" and version < 2:
            raise ValueError("rollback needs a previous version")
        if strategy == "substitute" and (not donor or donor[0] == object_id):
            raise ValueError("substitution needs a distinct donor object and version")
        self.object_id = object_id
        self.version = version
        self.block_count = block_count
        self.strategy = strategy
        self.donor = donor
        self.stall_seconds = stall_seconds
        self.loss_rng = random.Random(seed)
        # A client's random hits change how much garbage gets generated. Use a
        # separate stream so the seed still reproduces every trial's lost set.
        self.payload_rng = random.Random(f"garbage/{seed}")
        self.lost = frozenset()
        self.hit = None

    def choose_loss(self, d):
        """Call before the client starts each trial. A missing hit means no audit ran."""
        self.lost = frozenset(self.loss_rng.sample(range(self.block_count), d))
        self.hit = None

    @contextmanager
    def installed(self):
        honest = server.HANDLERS["audit"]

        def handle(command, storage_root):
            reply = honest(command, storage_root)
            if (reply.get("status") != "ok" or command["object_id"] != self.object_id
                    or command["version"] != self.version):
                return reply
            self.hit = not self.lost.isdisjoint(command["indices"])
            if not self.hit:
                return reply
            if self.strategy == "refuse":
                return {"status": "error", "code": "unavailable", "message": "sample unavailable"}
            if self.strategy == "stall":
                time.sleep(self.stall_seconds)
            elif self.strategy == "omit":
                reply["proofs"] = [p for p in reply["proofs"] if p["index"] not in self.lost]
            elif self.strategy == "garbage":
                for proof in reply["proofs"]:
                    if proof["index"] in self.lost:
                        original = proof["block"]
                        replacement = self.payload_rng.randbytes(len(original))
                        if replacement == original:
                            replacement = bytes([original[0] ^ 1]) + original[1:]
                        proof["block"] = replacement
            else:
                source = (self.object_id, self.version - 1) if self.strategy == "rollback" else self.donor
                # Use an equally shaped fixture so coverage, lengths and request metadata
                # remain valid. Only the proof's binding to the pinned root differs.
                alternate = honest(dict(command, object_id=source[0], version=source[1]), storage_root)
                if alternate.get("status") != "ok" or alternate["total_bytes"] != reply["total_bytes"]:
                    raise ValueError("source object/version must exist and match the canonical length")
                reply["proofs"] = alternate["proofs"]
            return reply

        with patch.dict(server.HANDLERS, audit=handle):
            yield self
