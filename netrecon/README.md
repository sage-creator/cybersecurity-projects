# NetRecon

A multi-threaded TCP port scanner with service detection and optional banner
grabbing. Pure Python standard library, no dependencies.

## Usage

```bash
python3 netrecon.py scanme.nmap.org
python3 netrecon.py 192.168.1.1 -p 1-1024
python3 netrecon.py 10.0.0.1 -p 22,80,443,3306 -b
python3 netrecon.py example.com -p 1-65535 -t 200 --timeout 0.5
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-p`, `--ports` | Port range or comma list (e.g. `22,80,1-1024`) | `1-1024` |
| `-t`, `--threads` | Thread count | `100` |
| `--timeout` | Socket timeout (seconds) | `1.0` |
| `-b`, `--banner` | Enable banner grabbing | off |

## How it works

Resolves the target, then uses a thread pool to attempt TCP connections across
the port set. Open ports are matched against a service map, and with `-b` it
sends a minimal HTTP request to grab the first line of any returned banner.

## Tests

```bash
python3 -m pytest
```

> Educational and authorized testing only. Only scan systems you own or have
> explicit permission to test. `scanme.nmap.org` is provided by the Nmap project
> for exactly this purpose.
