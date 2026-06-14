# File Integrity Monitor (FIM)

A lightweight Python security tool that watches a folder and alerts you the
moment any file inside it is **added, modified, or deleted** — similar in
concept to tools like Tripwire/OSSEC, used to detect unauthorized changes to
critical files on a system.

## How It Works
1. **Baseline mode** – scans the target folder and calculates a **SHA-256
   hash** of every file's contents, then saves these hashes to
   `baseline.json`.
2. **Monitor mode** – repeatedly rescans the folder at a fixed interval and
   compares the new hashes to the baseline:
   - If a file's hash changed → **MODIFIED** alert
   - If a file from the baseline is missing → **DELETED** alert
   - If a new file appears → **ADDED** alert

   Every alert is printed to the terminal **and** written with a timestamp to
   `fim_log.txt`.

## Concepts / Modules Used
- `hashlib` (SHA-256) – cryptographic hashing for tamper detection
- `os` / `os.walk` – recursive directory traversal
- `json` – persistent storage of the baseline
- `logging` – timestamped audit log of all alerts
- `argparse` – command-line interface

## How to Run

### 1. Create a baseline (first time, or after legitimate changes)
```bash
python3 fim.py /path/to/folder --init
```

### 2. Start monitoring
```bash
python3 fim.py /path/to/folder --interval 10
```
(`--interval` is in seconds, default = 10)

Press `Ctrl+C` to stop monitoring.

### Demo for interviews
1. Run `--init` on a test folder.
2. Start monitoring.
3. In another terminal, edit/delete/add a file in that folder.
4. Watch the `[ALERT]` messages appear in real time, and check
   `fim_log.txt` for the logged history.

## Possible Improvements (good talking points for interviews)
- Email/Slack/webhook notifications instead of just console + log
- Exclude certain file types or folders (e.g., `.git`, temp files)
- Store baseline in a database instead of JSON for larger systems
- Run as a background service (systemd/Windows service)
- Compare against a known-good hash list (whitelist) for malware detection
