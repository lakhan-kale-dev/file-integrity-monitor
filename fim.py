#!/usr/bin/env python3
"""
FIM — Advanced File Integrity Monitor  v3.0
=============================================
Usage:
  python fim.py init   <dir> [<dir2> ...] [--exclude *.tmp .git]
  python fim.py watch  <dir> [<dir2> ...] [--interval 10] [--dashboard] [--exclude ...]
  python fim.py status
  python fim.py events [--severity CRITICAL] [--limit 50]
  python fim.py export [--format csv|json] [--output FILE]
  python fim.py reset
"""

import argparse
import sys
import os
import csv
import json
import threading
import datetime

BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)

from core.engine import Database, FIMMonitor
from notifications.notifier import Notifier

# ── Color helpers ─────────────────────────────────────────────────────────────
RESET = "\033[0m";  BOLD   = "\033[1m"
RED   = "\033[91m"; YELLOW = "\033[93m"; GREEN  = "\033[92m"
CYAN  = "\033[96m"; ORANGE = "\033[33m"; GREY   = "\033[90m"

SEV_COLOR = {"CRITICAL": RED, "HIGH": ORANGE, "MEDIUM": YELLOW, "LOW": GREEN}
EV_COLOR  = {"ADDED": GREEN,  "MODIFIED": YELLOW, "DELETED": RED}

def c(text, color): return f"{color}{text}{RESET}"
def banner():
    print(f"""
{CYAN}{BOLD}
  ███████╗██╗███╗   ███╗
  ██╔════╝██║████╗ ████║
  █████╗  ██║██╔████╔██║
  ██╔══╝  ██║██║╚██╔╝██║
  ██║     ██║██║ ╚═╝ ██║
  ╚═╝     ╚═╝╚═╝     ╚═╝  v3.0  Advanced File Integrity Monitor
{RESET}""")


def print_alert(event: dict):
    sev   = event.get("severity", "LOW")
    etype = event.get("event_type", "?")
    fp    = event.get("filepath", "?")
    now   = datetime.datetime.now().strftime("%H:%M:%S")
    sc    = SEV_COLOR.get(sev,  GREEN)
    ec    = EV_COLOR.get(etype, CYAN)
    icons = {"ADDED": "➕", "MODIFIED": "✏️ ", "DELETED": "🗑️ "}
    icon  = icons.get(etype, "•")
    print(f"  {GREY}[{now}]{RESET}  "
          f"{sc}{BOLD}[{sev:8s}]{RESET}  "
          f"{ec}{icon} {etype:8s}{RESET}  "
          f"{fp}")


# ── Commands ──────────────────────────────────────────────────────────────────
def cmd_init(args):
    banner()
    db      = Database()
    monitor = FIMMonitor(db, exclude_patterns=args.exclude)
    dirs    = [os.path.abspath(d) for d in args.dirs]

    print(f"  {CYAN}Scanning {len(dirs)} director{'y' if len(dirs)==1 else 'ies'}...{RESET}\n")
    for d in dirs:
        if not os.path.isdir(d):
            print(f"  {RED}✗ Not found: {d}{RESET}")
            sys.exit(1)
        print(f"  {GREEN}✓{RESET} {d}")

    count = monitor.create_baseline(dirs)
    print(f"\n  {GREEN}{BOLD}Baseline created — {count} file(s) hashed.{RESET}")
    print(f"  {GREY}Run 'python fim.py watch {' '.join(args.dirs)}' to start monitoring.{RESET}\n")


def cmd_watch(args):
    banner()
    db       = Database()
    notifier = Notifier()

    def on_alert(event):
        print_alert(event)
        notifier.dispatch(event)

    monitor = FIMMonitor(db, exclude_patterns=args.exclude, alert_callback=on_alert)
    dirs    = [os.path.abspath(d) for d in args.dirs]

    if args.dashboard:
        try:
            from web.dashboard import run_dashboard, broadcast
            orig = on_alert
            def on_alert_with_broadcast(ev):
                orig(ev)
                broadcast(ev)
            monitor.alert_callback = on_alert_with_broadcast
            t = threading.Thread(target=run_dashboard, daemon=True)
            t.start()
            print(f"  {CYAN}Dashboard → http://localhost:5000{RESET}")
        except ImportError:
            print(f"  {YELLOW}Flask not installed — dashboard disabled.{RESET}")

    print(f"\n  {CYAN}Watching:{RESET}")
    for d in dirs:
        print(f"    {GREEN}→{RESET} {d}")
    print(f"  {GREY}Interval: {args.interval}s  |  Press Ctrl+C to stop{RESET}\n")
    print(f"  {'Time':8s}  {'Severity':10s}  {'Event':10s}  File")
    print(f"  {'─'*72}")

    try:
        monitor.start(dirs, interval=args.interval)
    except RuntimeError as e:
        print(f"\n  {RED}✗ {e}{RESET}\n")
        sys.exit(1)
    except KeyboardInterrupt:
        print(f"\n\n  {GREY}Monitoring stopped.{RESET}\n")


def cmd_status(args):
    banner()
    db    = Database()
    stats = db.get_stats()
    dirs  = db.get_dirs()

    print(f"  {BOLD}Watched Directories:{RESET}")
    if dirs:
        for d in dirs:
            exists = os.path.isdir(d)
            status = f"{GREEN}✓ exists{RESET}" if exists else f"{RED}✗ missing{RESET}"
            print(f"    {d}  [{status}]")
    else:
        print(f"    {GREY}None configured.{RESET}")

    print(f"\n  {BOLD}Event Summary:{RESET}")
    print(f"    Total events : {stats['total']}")
    for etype, count in stats.get("by_type", {}).items():
        ec = EV_COLOR.get(etype, CYAN)
        print(f"    {ec}{etype:12s}{RESET}: {count}")

    print(f"\n  {BOLD}By Severity:{RESET}")
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        count = stats.get("by_severity", {}).get(sev, 0)
        sc  = SEV_COLOR.get(sev, GREEN)
        bar = "█" * min(count, 30)
        print(f"    {sc}{sev:10s}{RESET}  {bar} {count}")
    print()


def cmd_events(args):
    banner()
    db     = Database()
    events = db.get_events(limit=args.limit, severity=args.severity)

    if not events:
        print(f"  {GREY}No events found.{RESET}\n")
        return

    print(f"  {'Time':19s}  {'Severity':10s}  {'Event':10s}  File")
    print(f"  {'─'*80}")
    for ev in events:
        sev   = ev.get("severity","LOW")
        etype = ev.get("event_type","?")
        fp    = ev.get("filepath","?")
        t     = ev.get("created_at","")[:19]
        sc    = SEV_COLOR.get(sev, GREEN)
        ec    = EV_COLOR.get(etype, CYAN)
        print(f"  {GREY}{t}{RESET}  {sc}{sev:10s}{RESET}  {ec}{etype:10s}{RESET}  {fp}")
    print()


def cmd_export(args):
    """Export event history to CSV or JSON."""
    banner()
    db     = Database()
    events = db.get_events(limit=10000)

    if not events:
        print(f"  {GREY}No events to export.{RESET}\n")
        return

    fmt    = args.format.lower()
    output = args.output or f"fim_export_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.{fmt}"

    if fmt == "csv":
        fieldnames = ["id","created_at","event_type","severity","filepath","directory","old_hash","new_hash"]
        with open(output, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(events)

    elif fmt == "json":
        with open(output, "w") as f:
            json.dump(events, f, indent=2)

    print(f"  {GREEN}✓ Exported {len(events)} events → {output}{RESET}\n")


def cmd_reset(args):
    db = Database()
    confirm = input("  Reset ALL baseline and event data? [y/N]: ").strip().lower()
    if confirm == "y":
        db.clear_baseline()
        db._conn().execute("DELETE FROM events")
        db._conn().execute("DELETE FROM watched_dirs")
        db._conn().commit()
        print(f"  {GREEN}✓ Reset complete.{RESET}\n")
    else:
        print(f"  {GREY}Cancelled.{RESET}\n")


# ── CLI ───────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        prog="fim",
        description="Advanced File Integrity Monitor v3.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python fim.py init   ./secrets --exclude *.tmp .git
  python fim.py watch  ./secrets --interval 5 --dashboard
  python fim.py events --severity CRITICAL --limit 50
  python fim.py export --format csv
  python fim.py export --format json --output my_report.json
  python fim.py status
  python fim.py reset
"""
    )
    sub = parser.add_subparsers(dest="command")

    # init
    p_init = sub.add_parser("init", help="Create baseline for directories")
    p_init.add_argument("dirs", nargs="+")
    p_init.add_argument("--exclude", nargs="*", default=[".git","__pycache__","*.tmp","*.pyc"])

    # watch
    p_watch = sub.add_parser("watch", help="Start monitoring")
    p_watch.add_argument("dirs", nargs="+")
    p_watch.add_argument("--interval", type=int, default=10)
    p_watch.add_argument("--dashboard", action="store_true")
    p_watch.add_argument("--exclude", nargs="*", default=[".git","__pycache__","*.tmp","*.pyc"])

    # status
    sub.add_parser("status", help="Show stats and watched dirs")

    # events
    p_ev = sub.add_parser("events", help="Show event history")
    p_ev.add_argument("--severity", choices=["LOW","MEDIUM","HIGH","CRITICAL"])
    p_ev.add_argument("--limit", type=int, default=50)

    # export
    p_ex = sub.add_parser("export", help="Export events to CSV or JSON")
    p_ex.add_argument("--format", choices=["csv","json"], default="csv")
    p_ex.add_argument("--output", help="Output filename (auto-generated if omitted)")

    # reset
    sub.add_parser("reset", help="Clear all baseline and event data")

    args = parser.parse_args()
    dispatch = {
        "init":   cmd_init,
        "watch":  cmd_watch,
        "status": cmd_status,
        "events": cmd_events,
        "export": cmd_export,
        "reset":  cmd_reset,
    }

    if args.command in dispatch:
        dispatch[args.command](args)
    else:
        banner()
        parser.print_help()


if __name__ == "__main__":
    main()
