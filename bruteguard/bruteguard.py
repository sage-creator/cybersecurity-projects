#!/usr/bin/env python3
"""BruteGuard - detect SSH brute-force activity in an auth.log file.

Parses failed and successful SSH logins, flags IPs over a threshold of failed
attempts, lists the most-targeted usernames, and warns when an IP that brute
forced also managed a successful login.

Defensive log analysis. Run against logs you are authorized to review.
"""

import argparse
import re
import sys
from collections import defaultdict

FAIL_RE = re.compile(
    r"(?P<ts>\w{3}\s+\d+\s[\d:]+).*?"
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
SUCCESS_RE = re.compile(
    r"(?P<ts>\w{3}\s+\d+\s[\d:]+).*?"
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def analyze(lines):
    """Parse log lines. Return a dict of aggregated results."""
    fails = defaultdict(list)       # ip -> [(ts, user), ...]
    successes = defaultdict(list)   # ip -> [(ts, user), ...]
    targeted = defaultdict(int)     # user -> fail count

    for line in lines:
        m = FAIL_RE.search(line)
        if m:
            fails[m["ip"]].append((m["ts"], m["user"]))
            targeted[m["user"]] += 1
            continue
        m = SUCCESS_RE.search(line)
        if m:
            successes[m["ip"]].append((m["ts"], m["user"]))

    return {
        "fails": dict(fails),
        "successes": dict(successes),
        "targeted": dict(targeted),
    }


def attackers(results, threshold):
    """Return {ip: fail_count} for IPs at or above the failure threshold."""
    return {
        ip: len(attempts)
        for ip, attempts in results["fails"].items()
        if len(attempts) >= threshold
    }


def report(results, threshold, top_n):
    fails = results["fails"]
    successes = results["successes"]
    targeted = results["targeted"]

    total_fails = sum(len(v) for v in fails.values())
    total_success = sum(len(v) for v in successes.values())
    flagged = attackers(results, threshold)

    print("=" * 58)
    print("  BruteGuard - SSH log analysis")
    print("=" * 58)
    print(f"  Failed logins        : {total_fails:,}")
    print(f"  Successful logins    : {total_success:,}")
    print(f"  Unique failing IPs   : {len(fails):,}")
    print(f"  Brute-force IPs (>={threshold}) : {len(flagged):,}")
    print("=" * 58)

    if flagged:
        print(f"\n  Top attackers (>= {threshold} failed attempts)")
        print("  " + "-" * 44)
        ranked = sorted(flagged.items(), key=lambda kv: kv[1], reverse=True)
        for ip, count in ranked[:top_n]:
            users = sorted({u for _, u in fails[ip]})
            warn = "  *** ALSO LOGGED IN ***" if ip in successes else ""
            shown = ", ".join(users[:4]) + (" ..." if len(users) > 4 else "")
            print(f"  {ip:<16} {count:>5} attempts -> {shown}{warn}")

    if targeted:
        print("\n  Most-targeted usernames")
        print("  " + "-" * 44)
        ranked = sorted(targeted.items(), key=lambda kv: kv[1], reverse=True)
        for user, count in ranked[:top_n]:
            print(f"  {user:<20} {count:>5}x")

    compromised = [ip for ip in successes if ip in flagged]
    if compromised:
        print("\n  WARNING: successful login(s) from brute-force IP(s)")
        print("  " + "-" * 44)
        for ip in compromised:
            for ts, user in successes[ip]:
                print(f"  {ts}  {user}@{ip}")
    print()


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="bruteguard",
        description="BruteGuard - detect SSH brute-force activity in auth.log",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python3 bruteguard.py /var/log/auth.log\n"
            "  python3 bruteguard.py auth.log -t 5 -n 20\n"
            "  python3 bruteguard.py sample_auth.log\n"
        ),
    )
    parser.add_argument("logfile", help="path to an SSH auth.log / syslog file")
    parser.add_argument("-t", "--threshold", type=int, default=10,
                        help="failed attempts before an IP is flagged (default: 10)")
    parser.add_argument("-n", "--top", type=int, default=10,
                        help="show the top N rows per section (default: 10)")
    args = parser.parse_args(argv)

    try:
        with open(args.logfile, "r", encoding="utf-8", errors="ignore") as fh:
            results = analyze(fh)
    except FileNotFoundError:
        print(f"[!] File not found: {args.logfile}", file=sys.stderr)
        sys.exit(1)

    report(results, args.threshold, args.top)


if __name__ == "__main__":
    main()
