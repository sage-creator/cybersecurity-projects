"""Tests for bruteguard log parsing and detection."""

import bruteguard

SAMPLE = [
    "Dec 20 10:14:01 s sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 1 ssh2",
    "Dec 20 10:14:03 s sshd[1]: Failed password for root from 203.0.113.9 port 2 ssh2",
    "Dec 20 10:14:05 s sshd[1]: Failed password for root from 203.0.113.9 port 3 ssh2",
    "Dec 20 10:14:07 s sshd[1]: Accepted password for root from 203.0.113.9 port 9 ssh2",
    "Dec 20 11:00:00 s sshd[2]: Failed password for invalid user pi from 198.51.100.23 port 1 ssh2",
    "Dec 20 09:30:15 s sshd[3]: Accepted publickey for sage from 192.168.1.50 port 4 ssh2",
    "Dec 20 13:00:00 s sshd[4]: Some unrelated log line that should be ignored",
]


def test_analyze_counts_fails_and_successes():
    r = bruteguard.analyze(SAMPLE)
    assert len(r["fails"]["203.0.113.9"]) == 3
    assert len(r["fails"]["198.51.100.23"]) == 1
    assert "203.0.113.9" in r["successes"]
    assert "192.168.1.50" in r["successes"]


def test_analyze_targeted_usernames():
    r = bruteguard.analyze(SAMPLE)
    assert r["targeted"]["root"] == 2
    assert r["targeted"]["admin"] == 1
    assert r["targeted"]["pi"] == 1


def test_attackers_threshold():
    r = bruteguard.analyze(SAMPLE)
    flagged = bruteguard.attackers(r, threshold=3)
    assert flagged == {"203.0.113.9": 3}


def test_attackers_lower_threshold_includes_more():
    r = bruteguard.analyze(SAMPLE)
    flagged = bruteguard.attackers(r, threshold=1)
    assert set(flagged) == {"203.0.113.9", "198.51.100.23"}


def test_ignores_unrelated_lines():
    r = bruteguard.analyze(SAMPLE)
    total_fails = sum(len(v) for v in r["fails"].values())
    assert total_fails == 4
