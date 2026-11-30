import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "code"))

import sampling


def test_xorshift_is_deterministic():
    first = sampling.XorShift32(sampling.SEED)
    second = sampling.XorShift32(sampling.SEED)
    draws = [first.next_u32() for _ in range(4)]
    assert draws == [second.next_u32() for _ in range(4)]
    assert draws[0] == sampling.xorshift32(sampling.SEED)


def test_exact_edges():
    assert sampling.exact_detection(4096, 128, 0) == 0.0
    assert sampling.exact_detection(4096, 128, 1) == 128 / 4096
    assert sampling.exact_detection(100, 128, 1) == 1.0


def test_full_simulation_matches_the_hypergeometric_model():
    results = sampling.run_simulation()
    output = os.path.join(os.path.dirname(__file__), "..", "eval", "sampling_results.json")
    sampling.write_results(output, results)
    previous = -1
    for row in results:
        exact = row["exact_detection"]
        simulated = row["simulated_detection"]
        assert abs(simulated - exact) < 0.01
        assert row["detected_trials"] >= previous
        previous = row["detected_trials"]
    assert results[0]["detected_trials"] == 0
