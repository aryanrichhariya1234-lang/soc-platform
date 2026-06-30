#!/usr/bin/env python3
"""
Generates sample Linux auth.log and Nginx access.log files containing both
normal traffic and simulated attack patterns, so the detection engine has
something interesting to find immediately after `docker compose up`.

Usage:
    python3 scripts/generate_sample_logs.py

Writes to sample-logs/auth.log and sample-logs/access.log by default.
Re-run any time to append fresh attack bursts (useful for live demos).
"""
import random
import datetime
import os
import sys

OUT_DIR = os.path.join(os.path.dirname(__file__), "..", "sample-logs")
AUTH_LOG = os.path.join(OUT_DIR, "auth.log")
ACCESS_LOG = os.path.join(OUT_DIR, "access.log")

HOST = "webserver01"
NORMAL_USERS = ["alice", "bob", "deploy", "ci-runner"]
ATTACKER_IPS = ["203.0.113.45", "198.51.100.9", "192.0.2.77"]
NORMAL_IPS = ["10.0.0.5", "10.0.0.12", "10.0.0.18"]
SENSITIVE_PATHS = ["/wp-login.php", "/.env", "/admin", "/.git/config", "/phpmyadmin"]
NORMAL_PATHS = ["/", "/index.html", "/api/health", "/static/app.js", "/favicon.ico"]
UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64)", "curl/8.4.0", "python-requests/2.31"]


def syslog_ts(dt):
    return dt.strftime("%b %e %H:%M:%S").replace("  ", " ")


def nginx_ts(dt):
    return dt.strftime("%d/%b/%Y:%H:%M:%S +0000")


def gen_auth_lines(start):
    lines = []
    t = start

    # --- Normal background traffic: occasional successful logins ---
    for _ in range(15):
        t += datetime.timedelta(seconds=random.randint(20, 180))
        user = random.choice(NORMAL_USERS)
        ip = random.choice(NORMAL_IPS)
        lines.append(f"{syslog_ts(t)} {HOST} sshd[{random.randint(1000,9999)}]: Accepted password for {user} from {ip} port {random.randint(40000,60000)} ssh2")

    # --- Brute force attack burst from one attacker IP ---
    attacker = ATTACKER_IPS[0]
    t += datetime.timedelta(seconds=30)
    for i in range(12):
        t += datetime.timedelta(seconds=random.randint(2, 8))
        user = random.choice(["root", "admin", "test", "ubuntu", "oracle"])
        lines.append(f"{syslog_ts(t)} {HOST} sshd[{random.randint(1000,9999)}]: Failed password for invalid user {user} from {attacker} port {random.randint(40000,60000)} ssh2")

    # --- Repeated targeted attempts against a single account from multiple IPs ---
    for ip in ATTACKER_IPS:
        for _ in range(3):
            t += datetime.timedelta(seconds=random.randint(5, 20))
            lines.append(f"{syslog_ts(t)} {HOST} sshd[{random.randint(1000,9999)}]: Failed password for admin from {ip} port {random.randint(40000,60000)} ssh2")

    # --- Impossible travel: same user, two distant IPs, minutes apart ---
    t += datetime.timedelta(minutes=2)
    lines.append(f"{syslog_ts(t)} {HOST} sshd[{random.randint(1000,9999)}]: Accepted password for alice from 10.0.0.5 port 51000 ssh2")
    t += datetime.timedelta(minutes=3)
    lines.append(f"{syslog_ts(t)} {HOST} sshd[{random.randint(1000,9999)}]: Accepted password for alice from 198.51.100.9 port 51001 ssh2")

    return lines


def gen_nginx_lines(start):
    lines = []
    t = start

    # --- Normal browsing traffic ---
    for _ in range(20):
        t += datetime.timedelta(seconds=random.randint(2, 15))
        ip = random.choice(NORMAL_IPS)
        path = random.choice(NORMAL_PATHS)
        ua = random.choice(UAS)
        lines.append(f'{ip} - - [{nginx_ts(t)}] "GET {path} HTTP/1.1" 200 {random.randint(200,2000)} "-" "{ua}"')

    # --- Vulnerability scanning burst from one IP ---
    scanner = ATTACKER_IPS[1]
    for path in SENSITIVE_PATHS:
        t += datetime.timedelta(seconds=random.randint(1, 4))
        lines.append(f'{scanner} - - [{nginx_ts(t)}] "GET {path} HTTP/1.1" 404 162 "-" "python-requests/2.31"')
    for path in SENSITIVE_PATHS:
        t += datetime.timedelta(seconds=random.randint(1, 4))
        lines.append(f'{scanner} - - [{nginx_ts(t)}] "GET {path}backup HTTP/1.1" 404 162 "-" "python-requests/2.31"')

    return lines


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)

    auth_lines = gen_auth_lines(now)
    nginx_lines = gen_nginx_lines(now)

    mode = "a" if "--append" in sys.argv else "w"
    with open(AUTH_LOG, mode) as f:
        f.write("\n".join(auth_lines) + "\n")
    with open(ACCESS_LOG, mode) as f:
        f.write("\n".join(nginx_lines) + "\n")

    print(f"Wrote {len(auth_lines)} auth lines to {AUTH_LOG}")
    print(f"Wrote {len(nginx_lines)} nginx lines to {ACCESS_LOG}")
    print("Includes: brute-force burst, multi-IP credential attack on 'admin', impossible travel for 'alice', and a path-scanning burst.")


if __name__ == "__main__":
    main()
