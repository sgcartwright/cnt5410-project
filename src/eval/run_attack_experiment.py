"""Measure one real TLS audit per independently drawn lost set."""
import argparse
from collections import Counter
from contextlib import contextmanager
import json
import math
from pathlib import Path
import platform
import random
from statistics import NormalDist
import sys
import tempfile
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "code"))

import server
from adversary import CachedHashAdversary
from client import ClientSession
from objects import Objects
from sampling import exact_detection, MISSING_ROWS

PLAINTEXT_BYTES = 16 * 1024**2


@contextmanager
def local_client(storage, timeout=120):
    handle = server.serve_background({"storage_root": str(storage), "bind_ip": "127.0.0.1", "port": 0})
    try:
        session = ClientSession({
            "username": "b1", "password": "local-b1-experiment",
            "server_ip": "127.0.0.1", "server_port": handle.port,
            "server_cert_sha256": handle.fingerprint, "timeout_seconds": timeout,
            "kdf_iterations": 1000, "checkpoint_path": str(storage / "b1-checkpoints.json"),
        })
        try:
            session.connect()
            require_status(session.signup(), "ok")
            yield session
        finally:
            session.close()
    finally:
        handle.stop.set()
        handle.socket.close()
        handle.thread.join(timeout=5)


def require_status(result, expected):
    if result.get("status") != expected:
        raise RuntimeError(f"expected {expected}, got {result}")
    return result


def upload(session, payload):
    object_id = require_status(session.new_object(), "ok")["object_id"]
    require_status(session.write(object_id, payload), "ok")
    return object_id


def wilson(detected, trials):
    z = NormalDist().inv_cdf(0.975)
    p = detected / trials
    center = detected + z*z / 2
    margin = z * math.sqrt(trials*p*(1-p) + z*z / 4)
    divisor = trials + z*z
    return [0.0 if detected == 0 else (center-margin)/divisor,
            1.0 if detected == trials else (center+margin)/divisor]


def measure(session, object_id, c, strategy, d, trials, seed):
    checkpoint = session.checkpoint.current(object_id)
    n = checkpoint["block_count"]
    adversary = CachedHashAdversary(object_id, checkpoint["version"], n, strategy, seed=seed)
    failure = "unavailable" if strategy == "refuse" else "invalid_proof"
    statuses = Counter()
    with adversary.installed():
        for _ in range(trials):
            adversary.choose_loss(d)
            result = session.audit(object_id)
            if adversary.hit is None:
                raise RuntimeError(f"audit did not reach the fixture: {result}")
            require_status(result, failure if adversary.hit else "verified")
            if adversary.hit and strategy == "garbage" and not result["message"].startswith("bad proof for block "):
                raise RuntimeError(f"unexpected source of rejection: {result}")
            if adversary.hit and strategy == "omit" and result["message"] != "sample coverage mismatch":
                raise RuntimeError(f"unexpected source of rejection: {result}")
            statuses[result["status"]] += 1
    detected = statuses[failure]
    ci = wilson(detected, trials)
    exact = exact_detection(n, c, d)
    row = dict(strategy=strategy, seed=seed, n=n, d=d, c=c, trials=trials, detected=detected,
               measured=detected/trials, wilson95=ci, exact=exact,
               exact_in_ci=ci[0] <= exact <= ci[1], statuses=dict(statuses))
    print(f"{strategy:8s} d={d:3d}  {detected}/{trials}  exact={exact:.7f}  CI={ci}", flush=True)
    return row


@contextmanager
def disk_flip(session, object_id, storage):
    """Separate control on a disposable upload. Restore its bytes on exit."""
    version = session.checkpoint.current(object_id)["version"]
    path = Objects.version_path(object_id, str(storage), version)
    with open(path, "r+b") as file:
        original = file.read(1)
        try:
            file.seek(0)
            file.write(bytes([original[0] ^ 1]))
            file.flush()
            yield
        finally:
            file.seek(0)
            file.write(original)


def run(storage, trials, comparison_trials, seed):
    seeds = random.Random(seed)
    with local_client(storage) as session, patch.object(server, "RATE_LIMIT_MAX", 10**9):
        object_id = upload(session, bytes(PLAINTEXT_BYTES))
        c = require_status(session.audit(object_id), "verified")["sample_size"]
        checkpoint = session.checkpoint.current(object_id)
        rows = [measure(session, object_id, c, "garbage", d, trials, seeds.getrandbits(64))
                for d in MISSING_ROWS]
        rows.extend(measure(session, object_id, c, strategy, 205, comparison_trials, seeds.getrandbits(64))
                    for strategy in ("omit", "refuse"))
        require_status(session.audit(object_id), "verified")
        control = Counter()
        with disk_flip(session, object_id, storage):
            for _ in range(5):
                result = require_status(session.audit(object_id), "invalid_proof")
                control[result["status"]] += 1
        require_status(session.audit(object_id), "verified")
    return dict(python=sys.version, platform=platform.platform(), seed=seed,
                plaintext_bytes=PLAINTEXT_BYTES, canonical_bytes=checkpoint["total_bytes"],
                confidence=0.95, rows=rows,
                disk_control=dict(changed_blocks=1, trials=sum(control.values()), statuses=dict(control)))


def plot(document, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import PercentFormatter

    rows = [row for row in document["rows"] if row["strategy"] == "garbage"]
    n, c = rows[0]["n"], rows[0]["c"]
    ds = range(max(row["d"] for row in rows) + 1)
    fig, ax = plt.subplots(figsize=(6.2, 3.2), layout="constrained")
    ax.plot([d/n for d in ds], [exact_detection(n, c, d) for d in ds],
            color="#1c6285", label="Exact probability")
    rates = [row["measured"] for row in rows]
    errors = [[row["measured"] - row["wilson95"][0] for row in rows],
              [row["wilson95"][1] - row["measured"] for row in rows]]
    ax.errorbar([r["d"]/n for r in rows], rates, yerr=errors, fmt="o", ms=5, capsize=4,
                color="#ab4424", label="Measured (95% Wilson interval)")
    ax.set(xlabel="Fraction of blocks lost (d/n)", ylabel="Detection per audit", ylim=(-0.045, 1.045))
    ax.xaxis.set_major_formatter(PercentFormatter(1, decimals=0))
    ax.yaxis.set_major_formatter(PercentFormatter(1, decimals=0))
    ax.grid(axis="y", alpha=0.22)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, loc="lower right")
    fig.savefig(path, dpi=220)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=1000)
    parser.add_argument("--comparison-trials", type=int, default=100)
    parser.add_argument("--seed", type=int, default=5410)
    parser.add_argument("--output-dir", type=Path, default=HERE)
    args = parser.parse_args()
    if min(args.trials, args.comparison_trials) < 1:
        parser.error("trial counts must be positive")
    with tempfile.TemporaryDirectory(prefix="b1-") as storage:
        document = run(Path(storage), args.trials, args.comparison_trials, args.seed)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "attack_results.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    plot(document, args.output_dir / "attack_detection.png")


if __name__ == "__main__":
    main()
