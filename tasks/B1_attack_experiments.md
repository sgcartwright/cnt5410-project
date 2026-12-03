# B1 — Malicious-server attack experiments

## Goal

The report's detection table (Table 1) comes from a pure math simulation. The report itself says it
"does not run the client, the server, or the Merkle verifier." B1 replaces that with **end-to-end
evidence**: a simulated malicious server attacks real stored objects, and the real client runs
`audit` against it. The goal is to show that measured detection rates match the formula
`P_detect = 1 - C(n-d, c) / C(n, c)` and that each attack ends in the right client state.

> **Important finding from B2 (read before starting):** the server rebuilds the Merkle tree from
> disk on every audit. Corrupting or deleting even one block **on disk** changes the sibling
> hashes on every path, so the very first audit fails no matter which blocks are sampled (50/50 in
> B2's run). Disk corruption therefore cannot be used to measure the sampling bound. To get
> `P_detect = 1 - C(n-d,c)/C(n,c)`, model a **cached-hash adversary**: it keeps the original node
> hashes, answers intact blocks with valid proofs, and fails only when a lost block is sampled.
> See `CachedHashAdversary` in `src/eval/run_repeated_audits.py` and report section 6. Keep a small
> disk-corruption run as a contrast.

### Deliverables

1. `src/eval/adversary.py`: a pluggable malicious-server layer with several attack strategies.
2. `src/tests/test_adversary.py`: one end-to-end test per strategy.
3. `src/eval/run_attack_experiment.py` → `src/eval/attack_results.json` and a figure
   `src/eval/attack_detection.png` comparing measured and exact detection, with 95% CIs.
4. `final_report/sections/attacks.tex`: a LaTeX section draft (about 0.5–0.75 page) plus one
   table or figure.
5. 2–3 slides and a short live demo script: tamper → `audit` → `invalid_proof`.

### Done when

- Every existing test still passes (`python -m pytest` from `src`, 21 passed before this work),
  and every new test passes.
- For each loss level, the exact detection probability falls inside the 95% Wilson interval of
  the measured rate. If it does not, explain why in the write-up.
- `src/code/server.py` and `src/code/client.py` are **not modified**. Production code stays honest;
  the attack exists only in eval and test code.

---

## Prompt (paste into Claude Code from the repo root)

```
You are working in a Python 3.11+ secure object store (CNT 5410 Group 7). Read README.md,
final_report/final_report_implementation.tex, src/code/server.py (especially handle_audit and the
HANDLERS table), src/code/client.py (ClientSession.audit and verify_audit_response),
src/code/merkle.py, src/code/sampling.py, src/tests/test_protocol.py (the running_server fixture
and make_client), src/eval/run_measurements.py, src/eval/run_repeated_audits.py (its
CachedHashAdversary class), and final_report/sections/scheduling.tex before writing code.

Key constraint: handle_audit rebuilds the Merkle tree from the stored file on every request, so
any on-disk corruption makes EVERY audit fail regardless of the sample. Detection-rate experiments
must therefore simulate an adversary that kept the original node hashes: call the honest handler
on the intact file and then corrupt/withhold only the challenged lost blocks. Do not measure
detection rates by editing the stored file. Follow the CachedHashAdversary pattern (wrap and
restore server.HANDLERS["audit"]) and generalize it to d lost blocks and several strategies.

Task: build an end-to-end malicious-server experiment. Do NOT modify src/code/server.py or
src/code/client.py. Work on a new git branch named b1-attacks.

1. Create src/eval/adversary.py. It installs a malicious audit handler by wrapping
   server.HANDLERS["audit"] (keep a reference to the original handler and provide
   install/uninstall functions or a context manager). The adversary picks a "lost set" of d block
   indices per object BEFORE it sees any challenge. It uses its own RNG seeded for
   reproducibility, never the client's. It then calls the honest handler and post-processes the
   response. Strategies:
     - "garbage": for challenged lost blocks, replace the block bytes with random bytes of the
       same length and keep the sibling hashes.
     - "omit": drop proofs for challenged lost blocks.
     - "refuse": if any lost block is challenged, return
       {"status":"error","code":"unavailable",...}.
     - "rollback": answer with the previous version's bytes and proofs, relabelled as the
       requested version (requires the object to have at least 2 versions).
     - "substitute": answer with blocks and proofs taken from another object.
     - "stall": sleep longer than the client's timeout_seconds before answering.
   Document the modelling assumption in a module docstring: a server that has truly lost a block
   cannot produce a valid one because SHA-256 is collision resistant, so "lost" is simulated by
   withholding or corrupting the response for those indices.

2. Create src/tests/test_adversary.py. Reuse the fixture pattern from test_protocol.py (copy the
   small helpers; do not import test modules). One test per strategy with d chosen so that the
   challenge certainly hits a lost block (for example, d = n). Assert the client's status:
   garbage/omit/rollback/substitute -> "invalid_proof", refuse -> "unavailable",
   stall -> "timeout" (use a short timeout_seconds, e.g. 1, and a sleep of about 2 s). Also assert
   that d = 0 gives "verified" and that the client's checkpoint is unchanged after every attack.
   Always uninstall the adversary in teardown.

3. Create src/eval/run_attack_experiment.py, modelled on run_measurements.py (temporary storage
   dir, serve_background, one ClientSession). Use kdf_iterations=1000 for speed. Raise the rate
   limit for this run only by setting server.RATE_LIMIT_MAX to a large value inside the script;
   do not edit limits.py. Upload one object of 16 MiB plaintext (n is about 4097 blocks;
   read n from the checkpoint, do not hard-code it). For d in {0, 1, 41, 205, 410} and the
   "garbage" strategy, pick a fresh lost set per trial and run T audits (default T=1000,
   configurable via --trials). Record per row: n, d, c, trials, detected count, measured rate,
   95% Wilson interval, the exact probability (reuse sampling.exact_detection), and the
   status breakdown. Also run a smaller T=100 pass for "omit" and "refuse" at d=205 to show that
   the strategy changes the failure state, not the detection rate. Write
   src/eval/attack_results.json with host info (python version, platform), and save a
   matplotlib figure src/eval/attack_detection.png (measured rate with CI error bars vs exact
   curve, x = d/n). Add matplotlib to requirements.txt only if it is not already there.

4. Write final_report/sections/attacks.tex: a self-contained LaTeX section titled
   "End-to-End Attack Experiments" (no \documentclass) with the method, the modelling assumption,
   a booktabs table of results, the figure, and 3–4 sentences of interpretation. Use only numbers
   from attack_results.json. Report honestly if any exact value falls outside its CI.

5. Add a short "Attack experiments" section to README.md describing how to run the tests and the
   experiment.

Run python -m pytest from src and the experiment script, and paste the final numbers in your
summary. Do not commit unless asked.
```

---

## Report and presentation hooks

- Report: insert `\input{sections/attacks}` after the current "Detection probability" subsection
  (section 6, `sections/scheduling.tex`, is already included before the Conclusions; graphicx is
  loaded and figures go in `final_report/figures/`).
- Slides: (1) threat model, malicious server S*; (2) attack strategies → client states table;
  (3) measured vs exact detection figure.
- Demo, about 40 s: write a 16 MiB object → `audit` shows `verified` → flip a byte in the
  version file on disk → `audit` repeatedly until `invalid_proof`. A larger d makes this
  near-instant.
- Individual Canvas comment: "Built the malicious-server adversary and the end-to-end attack
  experiment and tests; wrote the attack section and slides."
