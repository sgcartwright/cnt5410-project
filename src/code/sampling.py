# Detection-probability simulation for uniform sampling without replacement.
# This does not run the client, the server, or the Merkle verifier.

import json
import math
import os

N_BLOCKS = 4096
SAMPLE_SIZE = 128
TRIALS = 100_000
SEED = 5410
MISSING_ROWS = (0, 1, 41, 205, 410)


def xorshift32(state):
    state &= 0xFFFFFFFF
    state ^= (state << 13) & 0xFFFFFFFF
    state ^= state >> 17
    state ^= (state << 5) & 0xFFFFFFFF
    return state & 0xFFFFFFFF


class XorShift32:
    def __init__(self, seed):
        self.state = seed & 0xFFFFFFFF
        if self.state == 0:
            raise ValueError("seed must be nonzero")

    def next_u32(self):
        self.state = xorshift32(self.state)
        return self.state


def randbelow(rng, upper):
    """Uniform integer in [0, upper) via rejection sampling on the raw word."""
    if upper <= 0 or upper > 2**32:
        raise ValueError("invalid upper bound")
    limit = (2**32 // upper) * upper
    while True:
        draw = rng.next_u32()
        if draw < limit:
            return draw % upper


def trial_detects(rng, block_count, sample_size, missing):
    """Draw distinct indexes until a missing block appears or the sample ends."""
    remaining = block_count
    missing_left = missing
    for _ in range(sample_size):
        if remaining <= 0:
            return False
        draw = randbelow(rng, remaining)
        if draw < missing_left:
            return True
        remaining -= 1
    return False


def exact_detection(block_count, sample_size, missing):
    if missing <= 0:
        return 0.0
    intact = block_count - missing
    if intact < sample_size:
        return 1.0
    miss = math.comb(intact, sample_size) / math.comb(block_count, sample_size)
    return 1.0 - miss


def run_simulation(trials=TRIALS, seed=SEED, rows=MISSING_ROWS,
                   block_count=N_BLOCKS, sample_size=SAMPLE_SIZE):
    rng = XorShift32(seed)
    results = []
    for missing in rows:
        detected = 0
        for _ in range(trials):
            if trial_detects(rng, block_count, sample_size, missing):
                detected += 1
        exact = exact_detection(block_count, sample_size, missing)
        results.append({
            "missing_blocks": missing,
            "exact_detection": exact,
            "detected_trials": detected,
            "trials": trials,
            "simulated_detection": detected / trials,
        })
    return results


def write_results(path, results):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(results, handle, indent=2)
        handle.write("\n")


if __name__ == "__main__":
    output = os.path.join(os.path.dirname(__file__), "..", "eval", "sampling_results.json")
    rows = run_simulation()
    write_results(os.path.abspath(output), rows)
    for row in rows:
        print(
            f"missing={row['missing_blocks']} "
            f"exact={row['exact_detection']:.6%} "
            f"detected={row['detected_trials']} "
            f"simulated={row['simulated_detection']:.6%}"
        )
