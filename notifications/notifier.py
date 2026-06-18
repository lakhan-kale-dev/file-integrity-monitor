"""
Notification System
-------------------
Supports Email (SMTP), Webhook (Slack / generic HTTP POST),
Telegram Bot alerts, and Fast2SMS (Indian SMS service).
Configure via config.json — no alerts fire unless configured.

Rate limiting: same file will not trigger alerts more than once
per COOLDOWN_SECONDS (default 60) to prevent alert flooding.
"""

import json
import os
import smtplib
import urllib.request
import urllib.error
import threading
import time
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional

CONFIG_FILE     = "config.json"
COOLDOWN_SECONDS = 60   # same filepath won't re-alert within this window

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🟢",
}

EVENT_ICON = {
    "ADDED":    "➕",
    "MODIFIED": "✏️",
    "DELETED":  "🗑️",
}


def load_config() -> dict:
    try:
        with open(CONFIG_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _format_message(event: dict) -> str:
    sev   = event.get("severity", "LOW")
    etype = event.get("event_type", "?")
    fp    = event.get("filepath", "?")
    emoji = SEVERITY_EMOJI.get(sev, "⚪")
    icon  = EVENT_ICON.get(etype, "•")
    return f"{emoji} [{sev}] {icon} File {etype}: {fp}"


def _format_telegram(event: dict) -> str:
    sev   = event.get("severity", "LOW")
    etype = event.get("event_type", "?")
    fp    = event.get("filepath", "?")
    ts    = event.get("created_at", "")[:19].replace("T", " ")
    emoji = SEVERITY_EMOJI.get(sev, "⚪")
    icon  = EVENT_ICON.get(etype, "•")
    return (
        f"{emoji} *FIM Alert*\n"
        f"*Severity:* `{sev}`\n"
        f"*Event:* {icon} `{etype}`\n"
        f"*File:* `{fp}`\n"
        f"*Time:* `{ts}`"
    )


# ─── Email ────────────────────────────────────────────────────────────────────
def send_email(event: dict, cfg: dict):
    try:
        msg = MIMEMultipart()
        msg["From"]    = cfg["sender"]
        msg["To"]      = cfg["recipient"]
        msg["Subject"] = f"[FIM ALERT] {event['severity']} – {event['event_type']}"

        body = (
            f"FIM Alert\n"
            f"{'='*40}\n"
            f"Severity : {event['severity']}\n"
            f"Event    : {event['event_type']}\n"
            f"File     : {event['filepath']}\n"
            f"Directory: {event.get('directory','?')}\n"
            f"Time     : {event.get('created_at','?')}\n"
        )
        if event.get("old_hash"):
            body += f"Old Hash : {event['old_hash']}\n"
        if event.get("new_hash"):
            body += f"New Hash : {event['new_hash']}\n"

        msg.attach(MIMEText(body, "plain"))

        with smtplib.SMTP(cfg.get("smtp_host", "smtp.gmail.com"),
                          cfg.get("smtp_port", 587)) as s:
            s.starttls()
            s.login(cfg["sender"], cfg["password"])
            s.sendmail(cfg["sender"], cfg["recipient"], msg.as_string())
    except Exception as e:
        print(f"[!] Email send failed: {e}")


# ─── Webhook (Slack / generic) ────────────────────────────────────────────────
def send_webhook(event: dict, cfg: dict):
    url = cfg.get("url")
    if not url:
        return
    try:
        text    = _format_message(event)
        payload = json.dumps({"text": text}).encode()
        req = urllib.request.Request(
            url, data=payload,
            headers={"Content-Type": "application/json"}
        )
        urllib.request.urlopen(req, timeout=5)
    except urllib.error.URLError as e:
        print(f"[!] Webhook send failed: {e}")


# ─── Telegram ─────────────────────────────────────────────────────────────────
def send_telegram(event: dict, cfg: dict):
    """
    cfg keys:
      bot_token  — from @BotFather
      chat_id    — your personal chat_id (get from @userinfobot)
      min_severity — optional, default LOW
    """
    token   = cfg.get("bot_token")
    chat_id = cfg.get("chat_id")
    if not token or not chat_id:
        print("[!] Telegram: bot_token or chat_id missing in config.json")
        return
    try:
        text    = _format_telegram(event)
        payload = json.dumps({
            "chat_id":    chat_id,
            "text":       text,
            "parse_mode": "Markdown"
        }).encode()
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        req = urllib.request.Request(
            url, data=payload,
            headers={"Content-Type": "application/json"}
        )
        urllib.request.urlopen(req, timeout=10)
    except Exception as e:
        print(f"[!] Telegram send failed: {e}")


# ─── Pushbullet ───────────────────────────────────────────────────────────────
def send_pushbullet(event: dict, cfg: dict):
    """
    Send push notification via Pushbullet.
    cfg keys:
      access_token  — from pushbullet.com → Settings → Access Tokens
      min_severity  — optional, default LOW
    """
    token = cfg.get("access_token")
    if not token:
        print("[!] Pushbullet: access_token missing in config.json")
        return

    sev   = event.get("severity", "LOW")
    etype = event.get("event_type", "?")
    fp    = event.get("filepath", "?")
    emoji = SEVERITY_EMOJI.get(sev, "⚪")

    title = f"{emoji} FIM Alert — {sev}"
    body  = f"{etype}: {os.path.basename(fp)}\n{fp}"

    try:
        payload = json.dumps({
            "type":  "note",
            "title": title,
            "body":  body,
        }).encode()

        import base64
        credentials = base64.b64encode(f"{token}:".encode()).decode()

        req = urllib.request.Request(
            "https://api.pushbullet.com/v2/pushes",
            data=payload,
            headers={
                "Authorization": f"Basic {credentials}",
                "Content-Type":  "application/json",
            }
        )
        urllib.request.urlopen(req, timeout=10)
    except Exception as e:
        print(f"[!] Pushbullet send failed: {e}")


# ─── Fast2SMS (India) ─────────────────────────────────────────────────────────
def send_sms_fast2sms(event: dict, cfg: dict):
    """
    Send SMS via Fast2SMS (https://www.fast2sms.com) — Indian numbers only.

    cfg keys:
      api_key      — from Fast2SMS dashboard (Settings → Dev API)
      to           — mobile number(s), comma-separated e.g. "9876543210"
      min_severity — optional, default HIGH (SMS is more intrusive than others)

    Free tier gives ~Rs.50 credits on signup (~100 SMS).
    Sign up at: https://www.fast2sms.com
    """
    api_key = cfg.get("api_key")
    to      = cfg.get("to")
    if not api_key or not to:
        print("[!] Fast2SMS: api_key or to (mobile number) missing in config.json")
        return

    sev   = event.get("severity", "LOW")
    etype = event.get("event_type", "?")
    fp    = event.get("filepath", "?")
    ts    = event.get("created_at", "")[:19].replace("T", " ")

    # SMS body — kept short (160 chars) to fit in a single SMS
    body = f"FIM ALERT [{sev}] {etype}: {os.path.basename(fp)} at {ts}"
    body = body[:160]

    try:
        payload = json.dumps({
            "route":   "q",          # Quick SMS (DND numbers supported)
            "numbers": str(to),
            "message": body,
            "flash":   0,
        }).encode()

        req = urllib.request.Request(
            "https://www.fast2sms.com/dev/bulkV2",
            data=payload,
            headers={
                "authorization": api_key,
                "Content-Type":  "application/json",
            }
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read().decode())
            if not result.get("return"):
                print(f"[!] Fast2SMS error: {result.get('message', result)}")
    except Exception as e:
        print(f"[!] Fast2SMS send failed: {e}")


# ─── Rate Limiter ─────────────────────────────────────────────────────────────
class RateLimiter:
    """Prevent alert spam: same filepath won't re-alert within cooldown window."""
    def __init__(self, cooldown: int = COOLDOWN_SECONDS):
        self._cooldown = cooldown
        self._last_seen: dict = {}   # filepath -> last alert timestamp
        self._lock = threading.Lock()

    def should_alert(self, filepath: str, severity: str) -> bool:
        # CRITICAL always goes through regardless
        if severity == "CRITICAL":
            return True
        now = time.time()
        with self._lock:
            last = self._last_seen.get(filepath, 0)
            if now - last >= self._cooldown:
                self._last_seen[filepath] = now
                return True
            return False

    def clear(self):
        with self._lock:
            self._last_seen.clear()


# ─── Dispatcher ───────────────────────────────────────────────────────────────
class Notifier:
    def __init__(self, config_path: str = CONFIG_FILE,
                 cooldown: int = COOLDOWN_SECONDS):
        self.config_path = config_path
        self._rate_limiter = RateLimiter(cooldown)
        self._min_severity_order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

    def _cfg(self) -> dict:
        return load_config()

    def _should_notify(self, severity: str, min_sev: str) -> bool:
        try:
            return (self._min_severity_order.index(severity) >=
                    self._min_severity_order.index(min_sev))
        except ValueError:
            return True

    def dispatch(self, event: dict):
        severity = event.get("severity", "LOW")
        filepath = event.get("filepath", "")

        # Rate limit check (CRITICAL always bypasses)
        if not self._rate_limiter.should_alert(filepath, severity):
            return

        cfg = self._cfg()

        # Email
        email_cfg = cfg.get("email", {})
        if email_cfg.get("enabled") and self._should_notify(
                severity, email_cfg.get("min_severity", "HIGH")):
            threading.Thread(target=send_email, args=(event, email_cfg),
                             daemon=True).start()

        # Webhook
        wh_cfg = cfg.get("webhook", {})
        if wh_cfg.get("enabled") and self._should_notify(
                severity, wh_cfg.get("min_severity", "MEDIUM")):
            threading.Thread(target=send_webhook, args=(event, wh_cfg),
                             daemon=True).start()

        # Telegram
        tg_cfg = cfg.get("telegram", {})
        if tg_cfg.get("enabled") and self._should_notify(
                severity, tg_cfg.get("min_severity", "LOW")):
            threading.Thread(target=send_telegram, args=(event, tg_cfg),
                             daemon=True).start()

        # Pushbullet
        pb_cfg = cfg.get("pushbullet", {})
        if pb_cfg.get("enabled") and self._should_notify(
                severity, pb_cfg.get("min_severity", "LOW")):
            threading.Thread(target=send_pushbullet, args=(event, pb_cfg),
                             daemon=True).start()

        # Fast2SMS (India)
        sms_cfg = cfg.get("fast2sms", {})
        if sms_cfg.get("enabled") and self._should_notify(
                severity, sms_cfg.get("min_severity", "HIGH")):
            threading.Thread(target=send_sms_fast2sms, args=(event, sms_cfg),
                             daemon=True).start()
