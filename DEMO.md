# Secure Object Store — Functionalities Demo

Workflow to demonstrate the core functionalities of our program, by creating multiple users and having them create and share objects. This demo also displays how the program denies unauthorized access and runs audits.

Assumes Python 3.11+, dependencies already installed into `src\.venv`, and you are on Windows PowerShell unless a bash note says otherwise.

Replace placeholders when the script says to:

- `<FINGERPRINT>` — hex from the server log line `server_cert_sha256=...`
- `<OBJECT_ID>` — 32-char hex printed by `new`
- `<ALICE_SIGNING_KEY>` / `<ALICE_ENCRYPTION_KEY>` — from alice `public-keys`
- `<BOB_SIGNING_KEY>` / `<BOB_ENCRYPTION_KEY>` — from bob `public-keys`

---

## 0) Fresh start

Stop any running server with Ctrl+C in its terminal.

From the repository root:

```powershell
cd "C:\Users\scartwright\OneDrive - TEA\Documents\cnt5410-project"
if (Test-Path ".\run") { Rename-Item ".\run" ".\run-backup-$(Get-Date -Format yyyyMMdd-HHmmss)" }
New-Item -ItemType Directory -Path ".\run" | Out-Null
```

bash:

```bash
cd /path/to/cnt5410-project
[ -d run ] && mv run "run-backup-$(date +%Y%m%d-%H%M%S)"
mkdir run
```

---

## 1) Create configs

Create `run\server.json` with exactly:

```json
{
  "storage_root": "./storage",
  "bind_ip": "127.0.0.1",
  "port": 8282
}
```

Create `run\alice.json` with exactly (password can be anything you will remember; leave `server_cert_sha256` as the placeholder until step 2):

```json
{
  "username": "alice",
  "password": "alice-demo-pass",
  "server_ip": "127.0.0.1",
  "server_port": 8282,
  "server_cert_sha256": "<FINGERPRINT>",
  "trusted_users": {},
  "trusted_owners": {}
}
```

Create `run\bob.json` with exactly:

```json
{
  "username": "bob",
  "password": "bob-demo-pass",
  "server_ip": "127.0.0.1",
  "server_port": 8282,
  "server_cert_sha256": "<FINGERPRINT>",
  "trusted_users": {},
  "trusted_owners": {}
}
```

---

## 2) Start the server (Terminal A)

Keep this terminal open for the whole demo.

```powershell
cd "C:\Users\scartwright\OneDrive - TEA\Documents\cnt5410-project\src\code"
& "..\.venv\Scripts\python.exe" -u server.py "..\..\run\server.json"
```

Wait for lines like:

```text
Server listening on 127.0.0.1:8282
server_cert_sha256=................................
```

Copy the hex after `server_cert_sha256=`.

Edit both `run\alice.json` and `run\bob.json`: replace `<FINGERPRINT>` with that hex string. Save both files.

---

## 3) Client terminal setup (Terminal B)

```powershell
cd "C:\Users\scartwright\OneDrive - TEA\Documents\cnt5410-project\src\code"
$py = "..\.venv\Scripts\python.exe"
$alice = "..\..\run\alice.json"
$bob = "..\..\run\bob.json"
```

---

## 4) Public keys and signup

```powershell
& $py client.py $alice public-keys
```

Copy alice's two base64 values. You will need the signing key for bob's config later.

```powershell
& $py client.py $bob public-keys
```

Copy bob's two base64 values. You will need both for alice's config.

```powershell
& $py client.py $alice signup
& $py client.py $bob signup
```

Expect `signup successful` for each.

---

## 5) Wire trust maps (required before share)

Edit `run\alice.json` so `trusted_users` looks like this (paste bob's keys from step 4):

```json
"trusted_users": {
  "bob": {
    "signing_public_key_b64": "<BOB_SIGNING_KEY>",
    "encryption_public_key_b64": "<BOB_ENCRYPTION_KEY>"
  }
}
```

Edit `run\bob.json` so `trusted_owners` looks like this (paste alice's signing key only):

```json
"trusted_owners": {
  "alice": {
    "signing_public_key_b64": "<ALICE_SIGNING_KEY>"
  }
}
```

Save both files. Do not take keys from the server; only from `public-keys` output.

---

## 6) Create an object and show owner basics

```powershell
& $py client.py $alice new
```

Copy the printed 32-character hex id, then:

```powershell
$oid = "<OBJECT_ID>"
```

Empty write (no data argument), then read (blank body after the status line):

```powershell
& $py client.py $alice write $oid
& $py client.py $alice read $oid
```

Write text, read it back, list, info, audit:

```powershell
& $py client.py $alice write $oid "hello"
& $py client.py $alice read $oid
& $py client.py $alice list
& $py client.py $alice info $oid
& $py client.py $alice audit $oid
```

Expect read to show `hello`, list to show the object under `owned`, audit to say `verified`.

---

## 7) Unauthorized access (before share)

```powershell
& $py client.py $bob read $oid
& $py client.py $bob write $oid "evil"
```

Expect both to fail with `Invalid object ID` (same message as a missing object).

---

## 8) Share, pin, recipient read/audit

`1893456000` is a far-future Unix expiry (2030-01-01 UTC). Share is read-only.

```powershell
& $py client.py $alice share bob $oid read 1893456000
& $py client.py $bob pin $oid alice
& $py client.py $bob read $oid
& $py client.py $bob audit $oid
& $py client.py $bob write $oid "bob-try"
```

Expect pin/read/audit success, and bob's write to fail (`Invalid object ID`).

---

## 9) Revoke

```powershell
& $py client.py $alice share bob $oid revoke 0
& $py client.py $bob read $oid
```

Expect bob's read to fail with `Invalid object ID`.

---

## 10) Randomized audit watch and local log

```powershell
& $py client.py $alice audit-watch $oid --mean-seconds 1 --count 3
& $py client.py $alice audit-log $oid
```

Expect three `verified` lines, then the same entries from `audit-log`.

---

## 11) Delete

```powershell
& $py client.py $alice delete $oid
& $py client.py $alice list
& $py client.py $alice audit $oid
```

Expect delete success, object gone from list, audit failing (no trusted checkpoint / invalid object).

---

## Optional: stop the server

In Terminal A:

```text
Ctrl+C
```
