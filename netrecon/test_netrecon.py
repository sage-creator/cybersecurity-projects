"""Tests for netrecon port parsing and scanning against a local server."""

import socket
import threading
import time

import pytest

import netrecon


def test_parse_ports_single():
    assert netrecon.parse_ports("80") == [80]


def test_parse_ports_list():
    assert netrecon.parse_ports("22,80,443") == [22, 80, 443]


def test_parse_ports_range():
    assert netrecon.parse_ports("20-23") == [20, 21, 22, 23]


def test_parse_ports_mixed_and_deduped():
    assert netrecon.parse_ports("80,20-22,22") == [20, 21, 22, 80]


def test_parse_ports_reversed_range():
    assert netrecon.parse_ports("23-20") == [20, 21, 22, 23]


def test_parse_ports_drops_out_of_range():
    assert netrecon.parse_ports("0,80,70000") == [80]


def test_parse_ports_all_invalid_raises():
    with pytest.raises(ValueError):
        netrecon.parse_ports("0,99999")


def test_scan_detects_open_and_closed_ports():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    open_port = server.getsockname()[1]

    stop = threading.Event()

    def accept_loop():
        server.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = server.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    time.sleep(0.1)

    try:
        hit = netrecon.scan_port("127.0.0.1", open_port, timeout=1.0, grab_banner=False)
        assert hit is not None
        assert hit["port"] == open_port
    finally:
        stop.set()
        server.close()
        t.join(timeout=1)


def test_scan_closed_port_returns_none():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    closed_port = s.getsockname()[1]
    s.close()
    assert netrecon.scan_port("127.0.0.1", closed_port, timeout=0.5, grab_banner=False) is None
