import json
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "code"))

import pytest

import server
from client import ClientSession
from limits import BLOCK_SIZE
from objects import Objects
from scheduler import AuditLog, AuditScheduler, audit_log_path_for


# Helpers copied from test_protocol.py so the two modules stay independent.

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
    signup = session.signup()
    assert signup["status"] == "ok", signup
    return session


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.slept = []

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


class FakeCheckpoint:
    def current(self, object_id):
        return {"version": 3, "block_count": 1025}


class StubSession:
    """Returns scripted audit responses without a server."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.checkpoint = FakeCheckpoint()
        self.audited = []
        self.reconnects = 0

    def audit(self, object_id):
        self.audited.append(object_id)
        return self.responses.pop(0) if self.responses else {
            "status": "verified", "version": 3, "sample_size": 128,
            "block_count": 1025, "logical_bytes": 569344,
        }

    def close(self):
        pass

    def connect(self):
        self.reconnects += 1


def test_scheduler_runs_exactly_k_audits_and_logs_fields(tmp_path):
    fake = FakeClock()
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    session = StubSession([])
    scheduler = AuditScheduler(
        session, ["a" * 32, "b" * 32], 30.0, log,
        rng=random.Random(7), clock=fake.clock, sleep=fake.sleep, max_audits=5,
    )
    summary = scheduler.run()
    assert summary["audits"] == 5
    assert summary["counts"]["verified"] == 5
    assert len(fake.slept) == 5 and all(delay >= 0 for delay in fake.slept)
    records = log.records()
    assert len(records) == 5
    for record in records:
        assert set(record) == set(AuditLog.FIELDS)
        assert record["object_id"] in ("a" * 32, "b" * 32)
        assert record["version"] == 3
        assert record["sample_size"] == 128 and record["block_count"] == 1025
        assert record["status"] == "verified" and record["message"] is None
    assert log.records("a" * 32) == [r for r in records if r["object_id"] == "a" * 32]


def test_intervals_are_exponential_with_the_requested_mean():
    log = AuditLog(os.devnull)
    scheduler = AuditScheduler(StubSession([]), ["x"], 120.0, log, rng=random.Random(5410))
    draws = [scheduler.next_delay() for _ in range(20000)]
    mean = sum(draws) / len(draws)
    assert abs(mean - 120.0) / 120.0 < 0.10
    # Memoryless shape: about e^-1 of gaps exceed the mean.
    tail = sum(1 for value in draws if value > 120.0) / len(draws)
    assert abs(tail - 0.3679) < 0.02


def test_default_rng_is_system_random():
    scheduler = AuditScheduler(StubSession([]), ["x"], 1.0, AuditLog(os.devnull))
    assert isinstance(scheduler.rng, random.SystemRandom)


def test_timeout_is_recorded_and_the_schedule_continues(tmp_path):
    fake = FakeClock()
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    session = StubSession([
        {"status": "timeout", "message": "Communication error: timed out"},
        {"status": "unavailable", "message": "version unavailable"},
    ])
    summary = AuditScheduler(
        session, ["x"], 1.0, log, rng=random.Random(1),
        clock=fake.clock, sleep=fake.sleep, max_audits=3,
    ).run()
    assert [r["status"] for r in log.records()] == ["timeout", "unavailable", "verified"]
    assert summary["stopped_on_failure"] is False
    assert session.reconnects == 1


def test_stop_on_failure_can_be_disabled(tmp_path):
    fake = FakeClock()
    log = AuditLog(str(tmp_path / "audit.jsonl"))
    session = StubSession([{"status": "invalid_proof", "message": "bad proof for block 4"}])
    summary = AuditScheduler(
        session, ["x"], 1.0, log, rng=random.Random(1), clock=fake.clock,
        sleep=fake.sleep, max_audits=3, stop_on_failure=False,
    ).run()
    assert summary["audits"] == 3 and summary["counts"]["invalid_proof"] == 1
    assert summary["status"] == "invalid_proof"


def test_log_path_defaults_next_to_checkpoint_and_can_be_overridden(tmp_path):
    checkpoint = str(tmp_path / "alice-checkpoints.json")
    assert audit_log_path_for({}, checkpoint) == checkpoint + ".audit.jsonl"
    config_path = str(tmp_path / "alice.json")
    assert audit_log_path_for({"audit_log_path": "logs/a.jsonl"}, checkpoint, config_path) == \
        os.path.join(str(tmp_path), "logs/a.jsonl")


def test_torn_last_line_is_skipped(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(str(path))
    log.append({"object_id": "x", "status": "verified"})
    with open(path, "a", encoding="utf-8") as handle:
        handle.write('{"object_id": "x", "sta')
    assert len(log.records()) == 1


def test_live_scheduler_stops_on_a_corrupted_block(tmp_path, running_server):
    handle, storage = running_server
    alice = make_client(tmp_path, handle, "sched")
    object_id = alice.new_object()["object_id"]
    secret = b"scheduler-plaintext-marker-" * 400  # about 10.8 KB, 3 blocks
    assert alice.write(object_id, secret)["status"] == "ok"
    checkpoint = alice.checkpoint.current(object_id)
    assert checkpoint["block_count"] <= 128  # every audit samples every block

    log = AuditLog(audit_log_path_for(alice.config, alice.checkpoint.path))
    fake = FakeClock()
    healthy = AuditScheduler(
        alice, [object_id], 1.0, log, rng=random.Random(3),
        clock=fake.clock, sleep=fake.sleep, max_audits=3,
    ).run()
    assert healthy["counts"]["verified"] == 3

    path = Objects.version_path(object_id, str(storage), checkpoint["version"])
    data = bytearray(open(path, "rb").read())
    data[1 * BLOCK_SIZE + 17] ^= 0x01  # one bit inside block 1
    open(path, "wb").write(bytes(data))

    result = AuditScheduler(
        alice, [object_id], 1.0, log, rng=random.Random(4),
        clock=fake.clock, sleep=fake.sleep, max_audits=50,
    ).run()
    assert result["stopped_on_failure"] is True
    assert result["audits"] == 1
    records = log.records(object_id)
    assert len(records) == 4
    assert records[-1]["status"] == "invalid_proof"
    assert records[-1]["version"] == checkpoint["version"]
    # The checkpoint does not move, and the log never holds plaintext.
    assert alice.checkpoint.current(object_id)["root_b64"] == checkpoint["root_b64"]
    raw_log = open(log.path, "rb").read()
    assert b"scheduler-plaintext-marker" not in raw_log
    for line in raw_log.decode("utf-8").splitlines():
        assert set(json.loads(line)) == set(AuditLog.FIELDS)
    alice.close()
