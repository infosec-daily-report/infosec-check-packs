#!/usr/bin/env python3
"""Read-only defensive check pack template.

What it does
- Searches log files you point it at for indicator strings from indicators.txt
- Lists local accounts and listening or established network connections
- Optionally checks your own web address for commonly exposed paths

What it never does
- It does not change, delete, upload, or send anything
- It contains no exploit code and no payload
- A match is a suspicious indicator, not proof of compromise

Usage
  python3 check.py --logs /var/log/app.log /var/log/access.log
  python3 check.py --base-url https://your-own-site.example
  python3 check.py --logs app.log --out report.txt

Only run the base-url check against assets you own or are authorized to test.
"""

import argparse
import os
import pwd
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

EXPOSED_PATHS = [
    "/.git/HEAD",
    "/.env",
    "/.env.bak",
    "/config.php.bak",
    "/backup.zip",
    "/backup.sql",
    "/db.sql",
    "/.DS_Store",
    "/phpinfo.php",
    "/server-status",
]


def load_indicators(path):
    items = []
    if not os.path.exists(path):
        return items
    with open(path, encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith("#"):
                items.append(line)
    return items


def scan_logs(log_paths, indicators, out):
    out.append("[Log indicator search]")
    if not indicators:
        out.append("No indicators loaded. Fill indicators.txt from the post first.")
        return
    if not log_paths:
        out.append("No log files given. Pass them with --logs.")
        return
    hits = 0
    for log_path in log_paths:
        if not os.path.isfile(log_path):
            out.append(f"Missing file, skipped: {log_path}")
            continue
        out.append(f"File: {log_path}")
        shown = 0
        with open(log_path, encoding="utf-8", errors="ignore") as handle:
            for number, line in enumerate(handle, start=1):
                for indicator in indicators:
                    if indicator in line:
                        hits += 1
                        if shown < 50:
                            out.append(f"  line {number} [{indicator}] {line.strip()[:300]}")
                            shown += 1
                        break
        if shown == 0:
            out.append("  no matches")
        elif hits > shown:
            out.append(f"  showing first {shown} matches in this file")
    out.append(f"Total matches: {hits}. Treat matches as indicators to review, not proof.")


def list_accounts(out):
    out.append("")
    out.append("[Local accounts]")
    try:
        for entry in pwd.getpwall():
            if entry.pw_uid >= 1000 and entry.pw_name != "nobody":
                out.append(f"  {entry.pw_name} uid={entry.pw_uid} shell={entry.pw_shell}")
    except Exception as error:
        out.append(f"  could not list accounts: {error}")
    out.append("Review any account you do not recognize.")


def list_connections(out):
    out.append("")
    out.append("[Network connections]")
    for command in (["ss", "-tuna"], ["netstat", "-an"]):
        if shutil.which(command[0]):
            try:
                result = subprocess.run(command, capture_output=True, text=True, timeout=15)
                lines = result.stdout.strip().splitlines()
                out.extend("  " + line for line in lines[:80])
                if len(lines) > 80:
                    out.append(f"  showing first 80 of {len(lines)} lines")
                return
            except Exception as error:
                out.append(f"  {command[0]} failed: {error}")
                return
    out.append("  ss and netstat not found, skipped.")


def check_exposed_paths(base_url, out):
    out.append("")
    out.append("[Exposed path check on your own site]")
    base = base_url.rstrip("/")
    for path in EXPOSED_PATHS:
        url = base + path
        request = urllib.request.Request(url, method="HEAD")
        request.add_header("User-Agent", "defensive-check-pack")
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                status = response.status
        except urllib.error.HTTPError as error:
            status = error.code
        except Exception as error:
            out.append(f"  {path} error: {error}")
            continue
        flag = "REVIEW" if status == 200 else "ok"
        out.append(f"  {path} status={status} {flag}")


def main():
    parser = argparse.ArgumentParser(description="Read-only defensive check pack")
    parser.add_argument("--logs", nargs="*", default=[], help="log files to search")
    parser.add_argument("--indicators", default="indicators.txt")
    parser.add_argument("--base-url", default="", help="your own site, for exposed path check")
    parser.add_argument("--out", default="", help="also write the report to this file")
    args = parser.parse_args()

    out = []
    out.append("Defensive check report")
    out.append("Generated: " + datetime.now(timezone.utc).isoformat())
    out.append("This report lists suspicious indicators only. It does not confirm compromise.")
    out.append("")

    indicators = load_indicators(args.indicators)
    scan_logs(args.logs, indicators, out)
    list_accounts(out)
    list_connections(out)
    if args.base_url:
        check_exposed_paths(args.base_url, out)

    text = "\n".join(out)
    print(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
