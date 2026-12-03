# B2 — Audit scheduling, local audit log, and repeated-audit analysis

> **Status: done.** Implemented on branch `b2-scheduling` (scheduler.py, audit-watch/audit-log,
> test_scheduler.py, run_repeated_audits.py, report section 6). The optional fork check is not done.

## Goal

The expanded threat model planned items that the current code does not implement, and the report
shows one weakness. B2 covers both:

- **Unpredictable audit schedule.** The plan says audits run "on demand or on a randomized
  client-side schedule so S* cannot predict them." Today only on-demand `audit` exists.
- **Local audit record.** The plan says "Record outcomes and challenged versions locally; do not
  rely on server logs." Today the client keeps no audit history.
- **Single-block loss.** One audit catches one missing block out of 4096 only about 3% of the
  time. Repeated audits are the answer, with miss probability `(1 - c/n)^k`. B2 measures this and
  turns it into a concrete recommendation: how many audits, at what traffic cost compared with a
  full read.

### Deliverables

1. `src/code/scheduler.py`: a randomized audit scheduler and an append-only local audit log.
2. Client CLI commands `audit-watch` and `audit-log`, as a minimal addition to `client.py` `main()`.
3. `src/tests/test_scheduler.py`.
4. `src/eval/run_repeated_audits.py` → `src/eval/repeated_audit_results.json` and a figure
   `src/eval/repeated_audit_cdf.png`.
5. `final_report/sections/scheduling.tex`: a LaTeX section draft (about 0.5–0.75 page).
6. 2–3 slides covering scheduling, the repeated-audit result, limitations, and the conclusion.

### Done when

- Every existing test still passes, and every new test passes.
- The empirical CDF of "audits until detection" tracks `1 - (1 - c/n)^k`.
- Changes to `client.py` are limited to wiring the new commands. Do not modify `audit()` or
  `verify_audit_response()`, and do not modify `server.py`.

---

## Prompt (paste into Claude Code from the repo root)

```
You are working in a Python 3.11+ secure object store (CNT 5410 Group 7). Read README.md,
resources/expanded_threatmodel.tex (Section 3, items 3 and 4), final_report/final_report_implementation.tex,
src/code/client.py (ClientSession.audit, checkpoint_path_for, main), src/code/checkpoint.py,
src/code/limits.py, src/tests/test_protocol.py (running_server fixture, make_client, and
test_disk_faults_are_invalid_or_unavailable), and src/eval/run_measurements.py before writing code.

Task: add randomized audit scheduling with a local audit log, and measure repeated-audit
detection. Work on a new git branch named b2-scheduling. Do not modify server.py,
ClientSession.audit, or verify_audit_response.

1. Create src/code/scheduler.py:
   - AuditLog: an append-only JSON-lines file stored next to the checkpoint file (derive the path
     from the checkpoint path, e.g. "<checkpoint>.audit.jsonl"; allow a config override
     "audit_log_path"). Each record contains: UTC timestamp, object_id, pinned version,
     sample_size, block_count, status (verified / invalid_proof / unavailable / timeout / error),
     message, and logical_bytes when present. Never log keys or plaintext. Provide read/filter
     helpers.
   - AuditScheduler(session, object_ids, mean_interval_seconds, rng=None, clock=None, sleep=None):
     waits for exponentially distributed intervals (Poisson schedule) drawn from
     random.SystemRandom by default, picks an object uniformly at random each time, calls
     session.audit, and appends to the AuditLog. Exponential gaps are memoryless, so S* cannot
     predict the next audit from the previous one; say this in a docstring. Support max_audits
     and a stop_on_failure flag (default True: stop and return on invalid_proof; keep going on
     timeout/unavailable but record them). clock, sleep, and rng are injectable so tests run
     instantly and deterministically.

2. Wire two CLI commands into client.py main(), following the existing command style:
     audit-watch <object_id> [<object_id> ...] [--mean-seconds S] [--count K]
     audit-log [<object_id>]
   Print one line per audit and a final summary. Update the README "Client commands" section.

3. Create src/tests/test_scheduler.py (copy the fixture helpers from test_protocol.py; do not
   import test modules):
   - Fake sleep/clock: the scheduler performs exactly K audits and records K log lines with
     correct fields.
   - Intervals come from the injected rng (statistical sanity check over many draws with a
     seeded random.Random: mean within 10% of the target).
   - Live server: corrupt one byte inside block j of the stored version file (block j spans
     [j*4096, (j+1)*4096) in the canonical file from Objects.version_path). With
     stop_on_failure=True, the scheduler eventually stops on invalid_proof and the log's last
     record is invalid_proof. Use a small object so n <= 128 makes detection certain in one audit.
   - The audit log contains no plaintext bytes of the object.

4. Create src/eval/run_repeated_audits.py, modelled on run_measurements.py (temporary storage,
   serve_background, kdf_iterations=1000). Set server.RATE_LIMIT_MAX to a large value inside the
   script only. Upload an object with 8 MiB plaintext (n is about 2049; read n from the
   checkpoint). For each of T trials (default 300, --trials): restore the original version file,
   flip one byte in a uniformly random block, then call session.audit repeatedly until the status
   is not "verified" (cap at 2000 audits); record k = number of audits needed. Output
   repeated_audit_results.json with n, c, T, all k values, empirical CDF points, the theoretical
   CDF 1-(1-c/n)^k, the mean k vs theoretical n/c, and k_99 = ceil(ln(0.01)/ln(1-c/n)) for
   n in {1025, 2049, 4097, 6144} (the sizes from Table 2 of the report). Also compute cumulative
   audit bytes for k_99 audits (use the median logical_bytes per audit you measured) versus one
   full read of the canonical object, to answer: "is k_99 auditing cheaper than one full
   download?" Save a matplotlib figure repeated_audit_cdf.png (empirical vs theoretical CDF).
   Add matplotlib to requirements.txt only if it is not already there.

5. Write final_report/sections/scheduling.tex: a self-contained LaTeX section titled
   "Audit Scheduling and Repeated Audits" (no \documentclass) covering the Poisson schedule and
   why it is unpredictable, the local audit log (implements the plan's "record outcomes locally"
   item), the repeated-audit result with figure and table, the k_99 cost trade-off, and the limits:
   the scheduler only runs while the client runs, it does not recover data, and a server that
   loses data after the last audit is caught only by a later audit. Use only measured numbers.

Run python -m pytest from src and the experiment script, and paste the final numbers in your
summary. Do not commit unless asked.

Optional, only if everything above is done: owner/recipient fork check. Add a client command
that exports the owner's current owner-signed descriptor to a file, and a recipient command
that compares it to its pinned snapshot and reports "same version", "recipient behind", or
"fork" (same version number, different root). Add a test where the server shows the recipient
an older version than the owner.
```

---

## Report and presentation hooks

- Report: insert `\input{sections/scheduling}` after the measurement subsections, and update the
  Conclusions paragraph about single-block loss with the k_99 number.
- Slides: (1) why one audit is not enough (3% for a single block); (2) Poisson schedule and local
  log; (3) CDF figure and the k_99 vs full-read cost; (4) limitations and conclusion.
- Individual Canvas comment: "Implemented randomized audit scheduling and the local audit log,
  ran the repeated-audit analysis, wrote the scheduling section, conclusion, and slides."
