#!/usr/bin/env python3
"""NetRecon - a multi-threaded TCP port scanner with optional banner grabbing.

Educational and authorized testing only. Only scan hosts you own or have
explicit written permission to test.
"""

import argparse
import concurrent.futures
import socket
import sys
from datetime import datetime

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    27017: "MongoDB", 9200: "Elasticsearch", 5900: "VNC", 1433: "MSSQL",
}


def parse_ports(port_arg):
    """Turn '22,80,1-1024' into a sorted list of unique ints (1-65535)."""
    ports = set()
    for part in port_arg.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            start, end = int(start), int(end)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    valid = sorted(p for p in ports if 1 <= p <= 65535)
    if not valid:
        raise ValueError(f"no valid ports in {port_arg!r}")
    return valid


def banner_grab(ip, port, timeout=2.0):
    """Return the first line of any banner the service sends, or ''."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            data = s.recv(1024).decode(errors="ignore").strip()
            return data.splitlines()[0][:80] if data else ""
    except OSError:
        return ""


def scan_port(ip, port, timeout, grab_banner):
    """Return a result dict if the port is open, else None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                return {
                    "port": port,
                    "service": COMMON_PORTS.get(port, "unknown"),
                    "banner": banner_grab(ip, port) if grab_banner else "",
                }
    except OSError:
        pass
    return None


def resolve_host(target):
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[!] Could not resolve host: {target}", file=sys.stderr)
        sys.exit(1)


def run_scan(target, ports, threads, timeout, grab_banner):
    ip = resolve_host(target)
    print("=" * 54)
    print("  NetRecon - TCP port scanner")
    print("=" * 54)
    print(f"  Target  : {target} ({ip})")
    print(f"  Ports   : {len(ports)}   Threads: {threads}")
    print(f"  Started : {datetime.now():%Y-%m-%d %H:%M:%S}")
    print("=" * 54)

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(scan_port, ip, p, timeout, grab_banner) for p in ports]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
                extra = f"  [{result['banner']}]" if result["banner"] else ""
                print(f"  [OPEN]  {result['port']:<6} {result['service']:<14}{extra}")

    open_ports.sort(key=lambda r: r["port"])
    print("=" * 54)
    print(f"  Done. {len(open_ports)} open port(s). Finished {datetime.now():%H:%M:%S}")
    print("=" * 54)
    return open_ports


def build_parser():
    parser = argparse.ArgumentParser(
        prog="netrecon",
        description="NetRecon - multi-threaded TCP port scanner with banner grabbing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python3 netrecon.py scanme.nmap.org\n"
            "  python3 netrecon.py 192.168.1.1 -p 1-1024\n"
            "  python3 netrecon.py 10.0.0.1 -p 22,80,443,3306 -b\n"
            "  python3 netrecon.py example.com -p 1-65535 -t 200 --timeout 0.5\n"
        ),
    )
    parser.add_argument("target", help="target IP address or hostname")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="port range or comma list (default: 1-1024)")
    parser.add_argument("-t", "--threads", type=int, default=100,
                        help="number of worker threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="socket timeout in seconds (default: 1.0)")
    parser.add_argument("-b", "--banner", action="store_true",
                        help="enable banner grabbing on open ports")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        sys.exit(1)
    try:
        run_scan(args.target, ports, args.threads, args.timeout, args.banner)
    except KeyboardInterrupt:
        print("\n[!] Interrupted.", file=sys.stderr)
        sys.exit(130)


if __name__ == "__main__":
    main()
