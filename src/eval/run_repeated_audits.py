# Repeated audits against a single lost block, end to end.
#
# One audit samples c = 128 of n blocks, so it catches one bad block with
# probability exactly c/n. This script measures how many independent audits the
# real client needs before it reports invalid_proof, compares the empirical
# distribution with P(K <= k) = 1 - (1 - c/n)^k, and prices the audits needed
# for 99% single-block detection against one full read.
#
# Two failure models are run:
#   * cached-hash adversary (main experiment): the server lost one block but kept
#     the original Merkle node hashes, so it can answer every intact block with a
#     valid proof and fails only when the lost block is sampled. This is the case
#     the sampling bound describes. It is simulated by wrapping the audit handler
#     for this run only; server.py is unchanged.
#   * naive disk corruption: one bit flipped in the stored file. Our server
#     recomputes the tree from disk on every audit, so the corruption changes the
#     sibling hashes on every path and the first audit fails regardless of which
#     blocks are sampled.
#
# The adversary picks which block to lose with a seeded RNG; the client samples
# with SystemRandom as in production.
#
# Run from the src directory:
#   ../.venv/bin/python eval/run_repeated_audits.py [--trials 1000] [--seed 5410]

import argparse
import json
import math
import os
import platform
import random
import statistics
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "code"))

import server
from client import ClientSession
from limits import BLOCK_SIZE, MAX_SAMPLE
from objects import Objects

HERE = os.path.dirname(__file__)
OUTPUT = os.path.join(HERE, "repeated_audit_results.json")
FIGURE = os.path.join(HERE, "repeated_audit_cdf.png")
MEASUREMENTS = os.path.join(HERE, "measurement_results.json")
PLAINTEXT_BYTES = 8 * 1024 * 1024
AUDIT_CAP = 2000
NAIVE_TRIALS = 50
CONFIDENCE = 0.99


def theoretical_cdf(k, n, c):
    return 1.0 - (1.0 - min(c, n) / n) ** k


def audits_for(confidence, n, c):
    """Smallest k with 1 - (1 - c/n)^k >= confidence."""
    p = min(c, n) / n
    if p >= 1.0:
        return 1
    return math.ceil(math.log(1.0 - confidence) / math.log(1.0 - p))


def flip_one_block(original, rng):
    """Return (corrupted bytes, block index): one bit flipped in a uniform block."""
    block_count = max(1, math.ceil(len(original) / BLOCK_SIZE))
    block = rng.randrange(block_count)
    start = block * BLOCK_SIZE
    length = min(BLOCK_SIZE, len(original) - start)
    corrupted = bytearray(original)
    corrupted[start + rng.randrange(length)] ^= 1 << rng.randrange(8)
    return bytes(corrupted), block


class CachedHashAdversary:
    """Wraps server.HANDLERS["audit"]: answers honestly except for one lost block.

    Proofs come from the intact file (equivalent to having kept the original node
    hashes); the lost block's bytes are replaced, because without them the server
    cannot produce a block that hashes to the committed leaf.
    """

    def __init__(self, object_id):
        self.object_id = object_id
        self.lost_block = None
        self.original = server.HANDLERS["audit"]

    def __enter__(self):
        server.HANDLERS["audit"] = self.handle
        return self

    def __exit__(self, *exc):
        server.HANDLERS["audit"] = self.original

    def handle(self, command, storage_root):
        response = self.original(command, storage_root)
        if (self.lost_block is None or command.get("object_id") != self.object_id
                or response.get("status") != "ok"):
            return response
        for proof in response["proofs"]:
            if proof["index"] == self.lost_block:
                block = bytearray(proof["block"])
                block[0] ^= 0x01
                proof["block"] = bytes(block)
        return response


def cost_row(label, n, canonical, audit_bytes, source):
    c = min(MAX_SAMPLE, n)
    k99 = audits_for(CONFIDENCE, n, c)
    return {
        "label": label,
        "block_count": n,
        "sample_size": c,
        "per_audit_detection": c / n,
        "k99": k99,
        "canonical_bytes": canonical,
        "logical_audit_bytes": audit_bytes,
        "k99_audit_bytes": k99 * audit_bytes,
        "k99_cost_vs_full_read": k99 * audit_bytes / canonical,
        "break_even_audits": canonical / audit_bytes,
        "detection_at_break_even": theoretical_cdf(math.floor(canonical / audit_bytes), n, c),
        "source": source,
    }


def plot(document, path):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed; skipping figure")
        return False
    n, c = document["block_count"], document["sample_size"]
    ks = sorted(document["audits_to_detect"])
    trials = len(ks)
    k_max = max(max(ks), audits_for(CONFIDENCE, n, c)) + 5
    grid = list(range(0, k_max + 1))
    empirical = [sum(1 for value in ks if value <= k) / trials for k in grid]
    theory = [theoretical_cdf(k, n, c) for k in grid]

    blue, orange, ink, muted, grid_ink = "#257de0", "#f47230", "#191919", "#666666", "#e5e5e5"
    fig, ax = plt.subplots(figsize=(6.4, 3.6), dpi=200)
    ax.step(grid, empirical, where="post", color=blue, linewidth=2,
            label=f"Measured ({trials} trials)")
    ax.plot(grid, theory, color=orange, linewidth=2, linestyle=(0, (5, 3)),
            label=r"Exact $1-(1-c/n)^k$")
    k99 = audits_for(CONFIDENCE, n, c)
    ax.axhline(CONFIDENCE, color=muted, linewidth=0.8, linestyle=":")
    ax.axvline(k99, color=muted, linewidth=0.8, linestyle=":")
    ax.annotate(f"99% at k = {k99}", xy=(k99, CONFIDENCE), xytext=(k99 + 3, 0.80),
                color=ink, fontsize=8,
                arrowprops={"arrowstyle": "-", "color": muted, "linewidth": 0.8})
    ax.set_xlim(0, k_max)
    ax.set_ylim(0, 1.02)
    ax.set_xlabel("Audits performed (k)", color=ink, fontsize=9)
    ax.set_ylabel("P(loss detected)", color=ink, fontsize=9)
    ax.set_title(f"One lost block, n = {n} blocks, c = {c} samples per audit",
                 color=ink, fontsize=9, loc="left")
    ax.grid(True, color=grid_ink, linewidth=0.6)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(muted)
    ax.tick_params(colors=muted, labelsize=8)
    legend = ax.legend(loc="lower right", fontsize=8, frameon=False)
    for text in legend.get_texts():
        text.set_color(ink)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
    return True


def run(trials, seed):
    rng = random.Random(seed)  # adversary's choice of lost block; audits use SystemRandom
    # This run sends thousands of audits from one key; lift the limit here only.
    server.RATE_LIMIT_MAX = 10 ** 9
    with tempfile.TemporaryDirectory(prefix="repeat-audit-") as storage:
        handle = server.serve_background({"storage_root": storage, "bind_ip": "127.0.0.1", "port": 0})
        session = ClientSession({
            "username": "repeat",
            "password": "repeat-password-secret",
            "server_ip": "127.0.0.1",
            "server_port": handle.port,
            "server_cert_sha256": handle.fingerprint,
            "kdf_iterations": 1000,
            "timeout_seconds": 120,
            "checkpoint_path": os.path.join(storage, "repeat-checkpoints.json"),
            "trusted_users": {},
            "trusted_owners": {},
        })
        try:
            session.connect()
            assert session.signup()["status"] == "ok"
            object_id = session.new_object()["object_id"]
            assert session.write(object_id, b"\x00" * PLAINTEXT_BYTES)["status"] == "ok"
            checkpoint = session.checkpoint.current(object_id)
            n = checkpoint["block_count"]
            c = min(MAX_SAMPLE, n)
            path = Objects.version_path(object_id, storage, checkpoint["version"])
            with open(path, "rb") as handle_in:
                original = handle_in.read()

            baseline = session.audit(object_id)
            assert baseline["status"] == "verified", baseline
            audit_logical = baseline["logical_bytes"]
            audit_wire = session.last_response_bytes
            full = session.read(object_id)
            assert full["status"] == "ok" and full["fresh"], full
            read_wire = session.last_response_bytes

            def audits_until_failure():
                k = 0
                while k < AUDIT_CAP:
                    t0 = time.perf_counter()
                    result = session.audit(object_id)
                    audit_seconds.append(time.perf_counter() - t0)
                    k += 1
                    if result["status"] == "verified":
                        continue
                    if result["status"] != "invalid_proof":
                        other_statuses[result["status"]] = other_statuses.get(result["status"], 0) + 1
                    break
                return k

            audits_to_detect, lost_blocks, audit_seconds = [], [], []
            other_statuses = {}
            started = time.perf_counter()
            with CachedHashAdversary(object_id) as adversary:
                for trial in range(trials):
                    adversary.lost_block = rng.randrange(n)
                    lost_blocks.append(adversary.lost_block)
                    audits_to_detect.append(audits_until_failure())
                    if (trial + 1) % 25 == 0:
                        print(f"  trial {trial + 1}/{trials}: mean k so far "
                              f"{statistics.mean(audits_to_detect):.2f}", flush=True)
            elapsed = time.perf_counter() - started
            assert session.audit(object_id)["status"] == "verified"

            naive_trials = min(trials, NAIVE_TRIALS)
            naive_k = []
            for _ in range(naive_trials):
                corrupted, _block = flip_one_block(original, rng)
                with open(path, "wb") as handle_out:
                    handle_out.write(corrupted)
                naive_k.append(audits_until_failure())
            with open(path, "wb") as handle_out:
                handle_out.write(original)
            assert session.audit(object_id)["status"] == "verified"
        finally:
            session.close()
            handle.stop.set()
            if handle.socket is not None:
                handle.socket.close()
            handle.thread.join(timeout=5)

    mean_k = statistics.mean(audits_to_detect)
    stdev_k = statistics.stdev(audits_to_detect) if trials > 1 else 0.0
    half_width = 1.96 * stdev_k / math.sqrt(trials) if trials > 1 else 0.0
    k_points = sorted(set([1, 5, 10, 16, 25, 33, 50, 72, 100, audits_for(0.5, n, c),
                           audits_for(0.9, n, c), audits_for(CONFIDENCE, n, c)]))
    cdf_points = [{
        "k": k,
        "empirical": sum(1 for value in audits_to_detect if value <= k) / trials,
        "theoretical": theoretical_cdf(k, n, c),
    } for k in k_points]
    max_gap = max(
        abs(sum(1 for value in audits_to_detect if value <= k) / trials - theoretical_cdf(k, n, c))
        for k in range(1, max(audits_to_detect) + 1)
    )

    cost = [cost_row("8 MiB (this run)", n, checkpoint["total_bytes"], audit_logical, "measured here")]
    if os.path.exists(MEASUREMENTS):
        with open(MEASUREMENTS, encoding="utf-8") as handle_in:
            rows = json.load(handle_in)["rows"]
        for row in rows:
            if row["block_count"] > MAX_SAMPLE:
                cost.append(cost_row(row["label"], row["block_count"], row["canonical_bytes"],
                                     row["logical_audit_bytes"], "measurement_results.json"))
        cost.sort(key=lambda item: item["block_count"])

    document = {
        "python": sys.version,
        "platform": platform.platform(),
        "seed": seed,
        "trials": trials,
        "plaintext_bytes": PLAINTEXT_BYTES,
        "canonical_bytes": checkpoint["total_bytes"],
        "block_count": n,
        "sample_size": c,
        "per_audit_detection": c / n,
        "audit_cap": AUDIT_CAP,
        "audits_to_detect": audits_to_detect,
        "lost_blocks": lost_blocks,
        "naive_disk_corruption": {
            "trials": len(naive_k),
            "audits_to_detect": naive_k,
            "detected_on_first_audit": sum(1 for value in naive_k if value == 1),
        },
        "non_invalid_outcomes": other_statuses,
        "mean_audits": mean_k,
        "mean_audits_ci95": [mean_k - half_width, mean_k + half_width],
        "expected_audits": n / c,
        "median_audits": statistics.median(audits_to_detect),
        "max_audits": max(audits_to_detect),
        "max_cdf_gap": max_gap,
        "cdf_points": cdf_points,
        "k50": audits_for(0.5, n, c),
        "k90": audits_for(0.9, n, c),
        "k99": audits_for(CONFIDENCE, n, c),
        "logical_audit_bytes": audit_logical,
        "audit_response_bytes": audit_wire,
        "read_response_bytes": read_wire,
        "median_audit_seconds": statistics.median(audit_seconds),
        "total_audits": len(audit_seconds),
        "elapsed_seconds": elapsed,
        "cost_rows": cost,
    }
    return document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=5410)
    args = parser.parse_args()
    print(f"running {args.trials} trials", flush=True)
    document = run(args.trials, args.seed)
    with open(OUTPUT, "w", encoding="utf-8") as handle_out:
        json.dump(document, handle_out, indent=2)
        handle_out.write("\n")
    print(f"wrote {OUTPUT}")
    if plot(document, FIGURE):
        print(f"wrote {FIGURE}")
    print(
        f"n={document['block_count']} c={document['sample_size']} "
        f"mean k={document['mean_audits']:.2f} "
        f"(95% CI {document['mean_audits_ci95'][0]:.2f}-{document['mean_audits_ci95'][1]:.2f}, "
        f"expected {document['expected_audits']:.2f}) "
        f"max CDF gap={document['max_cdf_gap']:.4f} k99={document['k99']}"
    )
    naive = document["naive_disk_corruption"]
    print(f"naive disk corruption: {naive['detected_on_first_audit']}/{naive['trials']} "
          f"detected on the first audit")
    for row in document["cost_rows"]:
        print(f"  {row['label']}: n={row['block_count']} k99={row['k99']} "
              f"cost={row['k99_cost_vs_full_read']:.2f}x full read, "
              f"break-even after {row['break_even_audits']:.1f} audits "
              f"(detects {row['detection_at_break_even']:.1%})")


if __name__ == "__main__":
    main()
