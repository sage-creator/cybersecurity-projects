# BruteGuard

Detects SSH brute-force activity in an `auth.log` file. Flags attacking IPs,
lists the most-targeted usernames, and warns when an IP that brute forced also
landed a successful login. Pure Python standard library.

## Usage

```bash
# Analyze the system log
python3 bruteguard.py /var/log/auth.log

# Lower the threshold and show more rows
python3 bruteguard.py auth.log -t 5 -n 20

# Try the bundled sample
python3 bruteguard.py sample_auth.log
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-t`, `--threshold` | Failed attempts before an IP is flagged | `10` |
| `-n`, `--top` | Rows to show per section | `10` |

## Output

- Totals for failed and successful logins and unique failing IPs
- Top attacking IPs with the usernames they tried
- Most-targeted usernames
- A warning section listing any successful login from a flagged IP

## How it works

Two regexes pull the timestamp, username, and source IP out of `Failed password`
and `Accepted password/publickey` lines. Results are aggregated per IP and per
username, then any IP at or above the threshold is reported, cross-referenced
against successful logins to surface a likely compromise.

> Defensive log analysis. Run against logs you are authorized to review.
