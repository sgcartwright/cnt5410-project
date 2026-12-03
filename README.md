# Secure Object Store

Python 3 client and server for CNT 5410 Group 7. Clients encrypt objects before upload, keep a local Merkle checkpoint, and can audit a pinned version by sampling blocks instead of downloading the whole object.

The server speaks TLS 1.3 only. It does not enable TLS 1.3 early data. Each request is also signed by the client's Ed25519 key. Python 3.11 or newer is required.

## Setup

From the repository root.

PowerShell:

```powershell
python -m venv ".\src\.venv"
& ".\src\.venv\Scripts\python.exe" -m pip install -r requirements.txt
```

bash:

```bash
python -m venv "src/.venv"
"src/.venv/bin/python" -m pip install -r requirements.txt
```

Create a `run` directory for configs and storage. It is gitignored.

`run/server.json`:

```json
{
  "storage_root": "./storage",
  "bind_ip": "127.0.0.1",
  "port": 8282
}
```

Start the server from `src/code` so the local imports resolve.

PowerShell:

```powershell
cd "src\code"
& "..\.venv\Scripts\python.exe" server.py "..\..\run\server.json"
```

bash:

```bash
cd "src/code"
../.venv/bin/python server.py ../../run/server.json
```

The server prints `server_cert_sha256=<fingerprint>` on startup. Put that hex string in every client config. The first launch also writes `server-cert.pem` and `server-key.pem` under the storage root.

`run/alice.json`:

```json
{
  "username": "alice",
  "password": "replace-with-a-password",
  "server_ip": "127.0.0.1",
  "server_port": 8282,
  "server_cert_sha256": "<fingerprint from the server log>",
  "trusted_users": {},
  "trusted_owners": {}
}
```

Leave `password` out of the file if you want the client to prompt for it. Do not commit config files, the storage directory, checkpoint files, or the virtual environment.

## Client commands

Run these from `src/code`. The examples use the Windows venv path; on macOS or Linux, use `../.venv/bin/python` instead.

```powershell
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" public-keys
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" signup
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" new
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" write <object_id> "hello"
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" write-file <object_id> <path>
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" read <object_id>
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" list
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" info <object_id>
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" audit <object_id>
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" delete <object_id>
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" audit-watch <object_id> [<object_id> ...] [--mean-seconds 60] [--count 10]
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" audit-log [<object_id>]
```

`audit-watch` audits at random times: the gap between audits is exponentially distributed with the given mean (default 60 seconds), and each audit picks one of the listed objects at random, so the server cannot predict when or what is checked. It stops on the first failed proof, records timeouts and unavailable responses without stopping, and runs until `--count` audits or Ctrl+C. Every result is appended to a local log next to the checkpoint file, `<username>-checkpoints.json.audit.jsonl` (override with `"audit_log_path"` in the config). The log holds the object, version, sample shape, and status, never keys or plaintext. `audit-log` prints it.

`new` prints the object id. `public-keys` prints the signing and encryption public keys. Checkpoints are stored next to the config as `<username>-checkpoints.json`.

To share, copy each user's public keys into the other's config. The owner needs the recipient under `trusted_users`. The recipient needs the owner under `trusted_owners`. Keys are not taken from the server.

Owner config fragment:

```json
"trusted_users": {
  "bob": {
    "signing_public_key_b64": "<bob signing key>",
    "encryption_public_key_b64": "<bob encryption key>"
  }
}
```

Recipient config fragment:

```json
"trusted_owners": {
  "alice": {
    "signing_public_key_b64": "<alice signing key>"
  }
}
```

Share is read-only. `expiration` is a Unix timestamp.

```powershell
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" share bob <object_id> read 1893456000
& "..\.venv\Scripts\python.exe" client.py "..\..\run\bob.json" pin <object_id> alice
& "..\.venv\Scripts\python.exe" client.py "..\..\run\bob.json" audit <object_id>
& "..\.venv\Scripts\python.exe" client.py "..\..\run\alice.json" share bob <object_id> revoke 0
```

A revoked user's next copy of the object, on the owner's following write, uses a new content key. Deleting an object removes the server files and the local checkpoint, including the content key.

One JSON command must fit in 32 MiB. The largest stored object is about 24 MiB. A user quota of 64 MiB covers every retained version. The server allows 100 authenticated requests per signing key per 10 seconds.

## Tests and measurements

From `src`:

PowerShell:

```powershell
& ".\.venv\Scripts\python.exe" -m pytest
& ".\.venv\Scripts\python.exe" eval\run_measurements.py
& ".\.venv\Scripts\python.exe" eval\run_repeated_audits.py --trials 1000
```

bash:

```bash
.venv/bin/python -m pytest
.venv/bin/python eval/run_measurements.py
.venv/bin/python eval/run_repeated_audits.py --trials 1000
```

`pytest` includes the 100,000-trial sampling simulation and the client/server tests. The measurement script writes `src/eval/measurement_results.json`. The simulation writes `src/eval/sampling_results.json`.

`run_repeated_audits.py` stores an 8 MiB object, simulates a server that lost one block but kept the original Merkle hashes, and counts how many real audits the client needs to detect it. It writes `src/eval/repeated_audit_results.json` and the figure `src/eval/repeated_audit_cdf.png` (matplotlib), and compares the result with `1 - (1 - c/n)^k`. The simulated adversary wraps the server's audit handler for that run only. A 1,000-trial run takes a few minutes on localhost.
