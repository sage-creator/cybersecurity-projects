# Cybersecurity Projects

A small collection of self-contained Python security tools, built for learning,
labs, and CTF use. No third-party dependencies — Python 3.8+ standard library only.

| Project | What it does | Area |
|---------|--------------|------|
| [netrecon](./netrecon/) | Multi-threaded TCP port scanner with service detection and banner grabbing | Reconnaissance |
| [hashhound](./hashhound/) | Hash identifier, generator, and wordlist cracker (MD5 / SHA family) | Cryptography |
| [bruteguard](./bruteguard/) | SSH `auth.log` analyzer that detects brute-force activity | Blue team |

## Quick start

```bash
git clone https://github.com/sage-creator/cybersecurity-projects.git
cd cybersecurity-projects

python3 netrecon/netrecon.py scanme.nmap.org -p 1-1024
python3 hashhound/hashhound.py identify 5f4dcc3b5aa765d61d8327deb882cf99
python3 bruteguard/bruteguard.py bruteguard/sample_auth.log
```

Each folder has its own README with full usage.

## Notes

- [linux-troubleshooting](./linux-troubleshooting/): five real Linux problems, from
  stuck kernel updates to a silent WireGuard tunnel, with the diagnosis and fix

## Tests

Every tool ships with unit tests ([pytest](https://pytest.org)):

```bash
pip install pytest
python3 -m pytest
```

## Disclaimer

These tools are for education and authorized testing only. Only scan, crack, or
analyze systems and data you own or have explicit written permission to assess.
Use against `scanme.nmap.org` (provided by the Nmap project) or your own lab.

## License

[MIT](./LICENSE)
