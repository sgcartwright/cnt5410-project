# Randomized audit scheduling and the client's local audit log.
#
# The expanded threat model asks for audits "on demand or on a randomized
# client-side schedule so S* cannot predict them", and for audit outcomes to be
# recorded locally rather than trusted to server logs. This module provides both.

import json
import os
import random
import time
from datetime import datetime, timezone

AUDIT_STATUSES = ("verified", "invalid_proof", "unavailable", "timeout", "error")


def audit_log_path_for(config, checkpoint_path, config_path=None):
    """Default log location is next to the checkpoint file; config may override it."""
    configured = config.get("audit_log_path") if isinstance(config, dict) else None
    if isinstance(configured, str) and configured:
        if config_path and not os.path.isabs(configured):
            return os.path.join(os.path.dirname(os.path.abspath(config_path)), configured)
        return configured
    return f"{checkpoint_path}.audit.jsonl"


def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class AuditLog:
    """Append-only JSON-lines record of audit outcomes kept by the client.

    Records hold only audit metadata: object ID, pinned version, sample shape,
    status, and byte counts. They never hold keys, plaintext, or block contents.
    """

    FIELDS = (
        "timestamp", "object_id", "version", "sample_size", "block_count",
        "status", "message", "logical_bytes", "elapsed_seconds",
    )

    def __init__(self, path):
        self.path = path

    def append(self, record):
        clean = {key: record.get(key) for key in self.FIELDS}
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        line = json.dumps(clean, sort_keys=True)
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        return clean

    def records(self, object_id=None):
        if not os.path.exists(self.path):
            return []
        result = []
        with open(self.path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    # A torn final line after a crash is skipped, not fatal.
                    continue
                if object_id is None or record.get("object_id") == object_id:
                    result.append(record)
        return result


def make_record(session, object_id, response, elapsed_seconds):
    """Build a log record from an audit response and the client's own checkpoint."""
    checkpoint = session.checkpoint.current(object_id) or {}
    status = response.get("status")
    if status not in AUDIT_STATUSES:
        status = "error"
    version = response.get("version", checkpoint.get("version"))
    block_count = response.get("block_count", checkpoint.get("block_count"))
    return {
        "timestamp": _utc_now(),
        "object_id": object_id,
        "version": version,
        "sample_size": response.get("sample_size"),
        "block_count": block_count,
        "status": status,
        "message": None if status == "verified" else str(response.get("message") or ""),
        "logical_bytes": response.get("logical_bytes"),
        "elapsed_seconds": round(elapsed_seconds, 6),
    }


class AuditScheduler:
    """Run audits at exponentially distributed (Poisson) intervals.

    Exponential gaps are memoryless: the time since the last audit says nothing
    about when the next one comes, so a server that watches past audits cannot
    predict a quiet window. Delays come from random.SystemRandom by default, and
    the object audited each time is chosen uniformly at random.

    clock, sleep, and rng are injectable so tests run instantly and
    deterministically. The scheduler only runs while the client process runs.
    """

    def __init__(self, session, object_ids, mean_interval_seconds, log,
                 rng=None, clock=None, sleep=None, max_audits=None,
                 stop_on_failure=True, reconnect_on_timeout=True, on_result=None):
        if not object_ids:
            raise ValueError("at least one object ID is required")
        if not mean_interval_seconds or mean_interval_seconds <= 0:
            raise ValueError("mean interval must be positive")
        if max_audits is not None and max_audits < 0:
            raise ValueError("max_audits must be non-negative")
        self.session = session
        self.object_ids = list(object_ids)
        self.mean_interval_seconds = float(mean_interval_seconds)
        self.log = log
        self.rng = rng if rng is not None else random.SystemRandom()
        self.clock = clock if clock is not None else time.monotonic
        self.sleep = sleep if sleep is not None else time.sleep
        self.max_audits = max_audits
        self.stop_on_failure = stop_on_failure
        self.reconnect_on_timeout = reconnect_on_timeout
        self.on_result = on_result

    def next_delay(self):
        return self.rng.expovariate(1.0 / self.mean_interval_seconds)

    def run_once(self):
        object_id = self.rng.choice(self.object_ids)
        started = self.clock()
        try:
            response = self.session.audit(object_id)
        except Exception as exc:  # A broken connection must not kill the schedule.
            response = {"status": "error", "message": f"audit raised: {exc}"}
        record = self.log.append(
            make_record(self.session, object_id, response, self.clock() - started)
        )
        if record["status"] == "timeout" and self.reconnect_on_timeout:
            # A late reply would desynchronize the framed stream, so start fresh.
            try:
                self.session.close()
                self.session.connect()
            except Exception:
                pass
        if self.on_result is not None:
            self.on_result(record)
        return record

    def run(self):
        """Run until max_audits is reached or, with stop_on_failure, a proof fails.

        Returns a summary with per-status counts and the records written.
        """
        records = []
        counts = {status: 0 for status in AUDIT_STATUSES}
        stopped_on_failure = False
        while self.max_audits is None or len(records) < self.max_audits:
            self.sleep(self.next_delay())
            record = self.run_once()
            records.append(record)
            counts[record["status"]] += 1
            if self.stop_on_failure and record["status"] == "invalid_proof":
                stopped_on_failure = True
                break
        return {
            "status": "invalid_proof" if counts["invalid_proof"] else "ok",
            "audits": len(records),
            "counts": counts,
            "stopped_on_failure": stopped_on_failure,
            "records": records,
        }
