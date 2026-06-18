# ⬡ FIM — Advanced File Integrity Monitor v3.0

> A professional-grade, multi-directory file integrity monitoring tool with real-time web dashboard, Telegram/Email/Slack alerts, smart rate limiting, SQLite persistence, Docker support, and a full unit test suite.

---

## Features

| Feature | v1 (Basic) | v2 | v3 (Current) |
|---|---|---|---|
| Hashing | SHA-256 ✓ | SHA-256 (64KB chunks) | ✓ |
| Storage | JSON file | SQLite database | ✓ |
| Directories | Single | Multiple | ✓ |
| Severity levels | None | CRITICAL/HIGH/MEDIUM/LOW | ✓ |
| Email alerts | None | ✓ | ✓ |
| Slack webhook | None | ✓ | ✓ |
| **Telegram alerts** | None | None | ✅ **NEW** |
| **Alert rate limiting** | None | None | ✅ **NEW** |
| Dashboard bar chart | None | Counters only | ✅ **NEW** |
| **Export CSV/JSON** | None | None | ✅ **NEW** |
| **Unit tests** | None | None | ✅ **NEW** |
| **Docker support** | None | None | ✅ **NEW** |
| Exclude patterns | None | ✓ | ✓ |
| CLI sub-commands | Basic | Color-coded | ✓ |

---

## Project Structure

```
FIM-Advanced/
├── fim.py                  ← Main entry point (CLI)
├── config.example.json     ← Notification config template
├── requirements.txt        ← Dependencies
├── Dockerfile              ← Container support
├── docker-compose.yml      ← One-command deploy
│
├── core/
│   └── engine.py           ← Hashing, scanning, DB, monitor logic
│
├── notifications/
│   └── notifier.py         ← Email + Slack + Telegram + Rate limiter
│
├── web/
│   └── dashboard.py        ← Flask real-time dashboard (SSE + bar chart)
│
└── tests/
    ├── test_engine.py      ← Unit tests for core engine
    └── test_notifier.py    ← Unit tests for rate limiter
```

---

## Quick Start

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Create a baseline
```bash
python fim.py init ./my_folder
python fim.py init ./secrets ./configs ./scripts   # multiple dirs
python fim.py init ./project --exclude .git __pycache__ *.tmp
```

### 3. Start monitoring
```bash
python fim.py watch ./my_folder --interval 10
python fim.py watch ./my_folder --interval 5 --dashboard   # with live UI
```

### 4. Other commands
```bash
python fim.py events                      # last 50 events
python fim.py events --severity CRITICAL  # filter by severity
python fim.py export --format csv         # export to CSV
python fim.py export --format json --output report.json
python fim.py status                      # summary + bar chart
python fim.py reset                       # clear database
```

---

## Telegram Setup (Phone Alerts) 📱

Get free real-time alerts on your phone in 3 steps:

**Step 1 — Create a bot**
1. Open Telegram → search `@BotFather`
2. Send `/newbot` → follow prompts → copy the **bot token**

**Step 2 — Get your chat ID**
1. Search `@userinfobot` in Telegram
2. Send `/start` → copy your **id** number

**Step 3 — Configure**
```json
{
  "telegram": {
    "enabled": true,
    "bot_token": "123456789:ABCDefGhIJKlmNoPQRsTUVwxyZ",
    "chat_id": "987654321",
    "min_severity": "LOW"
  }
}
```

Now every file change sends a message like:
```
🔴 FIM Alert
Severity: CRITICAL
Event: 🗑️ DELETED
File: /secrets/api_key.pem
Time: 2026-06-16 14:32:01
```

---

## SMS Alerts via Fast2SMS 📲 (India)

Free SMS alerts on any Indian mobile number — no Telegram needed.

**Step 1 — Register**
Go to [fast2sms.com](https://www.fast2sms.com) → Sign up (free, Rs.50 credits on signup)

**Step 2 — Get API Key**
Login → Settings → Dev API → copy your API key

**Step 3 — Configure**
```json
{
  "fast2sms": {
    "enabled": true,
    "api_key": "YOUR_API_KEY_HERE",
    "to":      "9876543210",
    "min_severity": "HIGH"
  }
}
```

You'll receive SMS like:
```
FIM ALERT [CRITICAL] DELETED: api_key.pem at 2026-06-16 14:32:01
```

> Free tier is enough for testing and demo. For production use, recharge as needed.

---



Prevents alert flooding — same file won't trigger repeat notifications within **60 seconds** (except `CRITICAL` which always fires immediately).

Configure cooldown in code or extend `Notifier(cooldown=120)` for 2 minutes.

---

## Severity Levels

| Level | Triggered By |
|---|---|
| 🔴 **CRITICAL** | Any DELETED event, `.py` `.sh` `.exe` `.key` `.pem` files |
| 🟠 **HIGH** | `.json` `.yaml` `.env` `.conf` `.ini` config files |
| 🟡 **MEDIUM** | `.txt` `.md` `.log` `.csv` |
| 🟢 **LOW** | All other file types |

---

## Docker

```bash
# Build and run (monitors ./watched directory)
mkdir watched
docker-compose up --build

# Init baseline first
docker-compose run --rm --profile init fim-init

# Dashboard at http://localhost:5000
```

---

## Running Tests

```bash
pip install pytest
python -m pytest tests/ -v
```

---

## Web Dashboard

Run with `--dashboard` flag → open `http://localhost:5000`

- **Live event feed** — Server-Sent Events, no refresh needed
- **Severity bar chart** — visual distribution of CRITICAL/HIGH/MEDIUM/LOW
- **Event type counters** — ADDED / MODIFIED / DELETED
- **Dark theme** — easy on the eyes

---

## CLI Reference

```
python fim.py init   <dir> [<dir2>...]  [--exclude PATTERN...]
python fim.py watch  <dir> [<dir2>...]  [--interval N] [--dashboard] [--exclude ...]
python fim.py events                    [--severity LEVEL] [--limit N]
python fim.py export                    [--format csv|json] [--output FILE]
python fim.py status
python fim.py reset
```

---

## Concepts Used

- `hashlib` — SHA-256 cryptographic hashing (64KB chunks for large files)
- `sqlite3` — persistent relational storage (baseline + events + watched dirs)
- `os.walk` — recursive directory traversal with pre-scan exclude pruning
- `threading` — non-blocking monitor loop + daemon notification threads
- `argparse` — professional sub-command CLI
- `smtplib` / `urllib` — email and webhook delivery (zero external deps)
- `flask` + SSE — real-time push to browser dashboard
- `fnmatch` — glob-style exclude pattern matching
- `unittest` / `pytest` — full unit test coverage
- `Docker` — containerized deployment

---

## CV Talking Points

- Chose **SQLite over JSON** for queryability, ACID guarantees, and scalability
- **SSE over WebSocket** — simpler, one-way push, no extra library
- **Rate limiter** prevents alert fatigue; CRITICAL always bypasses cooldown
- Notifications run in **daemon threads** so they never block the scan loop
- **Telegram Bot API** used directly via `urllib` — no third-party SDK needed
- Exclude patterns prune `os.walk` **before** hashing, not after — much faster
- **Modular packages** (core / notifications / web) for maintainability
- **Docker + docker-compose** for reproducible, one-command deployment
- **19 unit tests** covering hashing, scanning, DB ops, severity, rate limiting
