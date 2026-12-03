"""Exercise response faults over TLS against the client's actual verifier."""
import copy
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "eval"))
from adversary import CachedHashAdversary
from run_attack_experiment import local_client, upload


@pytest.mark.parametrize(("strategy", "status", "reason"), [
    ("garbage", "invalid_proof", "bad proof for block"),
    ("omit", "invalid_proof", "sample coverage mismatch"),
    ("refuse", "unavailable", "sample unavailable"),
    ("rollback", "invalid_proof", "bad proof for block"),
    ("substitute", "invalid_proof", "bad proof for block"),
    ("stall", "timeout", "Communication error"),
])
def test_response_fault(tmp_path, strategy, status, reason):
    with local_client(tmp_path, timeout=1 if strategy == "stall" else 30) as session:
        object_id = upload(session, b"a" * 9000)
        donor = None
        if strategy == "rollback":
            assert session.write(object_id, b"b" * 9000)["status"] == "ok"
        if strategy == "substitute":
            other = upload(session, b"c" * 9000)
            donor = (other, session.checkpoint.current(other)["version"])

        before = copy.deepcopy(session.checkpoint.current(object_id))
        disk_checkpoint = Path(session.checkpoint.path).read_bytes()
        n = before["block_count"]
        fault = CachedHashAdversary(object_id, before["version"], n, strategy, seed=5410, donor=donor)
        with fault.installed():
            fault.choose_loss(0)
            assert session.audit(object_id)["status"] == "verified"
            assert fault.hit is False
            fault.choose_loss(n)
            if donor:
                assert session.audit(donor[0])["status"] == "verified"
            result = session.audit(object_id)
            assert result["status"] == status, result
            assert result["message"].startswith(reason), result
            assert fault.hit is True
            assert session.checkpoint.current(object_id) == before
            assert Path(session.checkpoint.path).read_bytes() == disk_checkpoint

        if strategy == "stall":
            # A delayed reply belongs to the old TLS stream.
            session.close()
            session.connect()
        assert session.audit(object_id)["status"] == "verified"


def test_loss_schedule_independent_of_previous_challenge(tmp_path):
    with local_client(tmp_path) as session:
        object_id = upload(session, b"a" * 9000)
        pin = session.checkpoint.current(object_id)
        n = pin["block_count"]
        observed, replay = [
            CachedHashAdversary(object_id, pin["version"], n, "garbage", seed=42)
            for _ in range(2)
        ]
        observed.choose_loss(n)
        replay.choose_loss(n)
        with observed.installed():
            assert session.audit(object_id)["status"] == "invalid_proof"
        for _ in range(10):
            observed.choose_loss(1)
            replay.choose_loss(1)
            assert observed.lost == replay.lost
