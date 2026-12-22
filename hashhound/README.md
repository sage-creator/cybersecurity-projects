# HashHound

A hash toolkit with three modes: identify a hash type from its length, generate
a hash from a string, and crack a hash against a wordlist. Supports MD5 and the
SHA-2 family. Standard library only.

## Commands

```bash
# Identify a hash type
python3 hashhound.py identify 5f4dcc3b5aa765d61d8327deb882cf99

# Generate a hash from a string
python3 hashhound.py generate "mysecretpassword" -a sha256

# Crack a hash with a wordlist (e.g. rockyou.txt)
python3 hashhound.py crack 5f4dcc3b5aa765d61d8327deb882cf99 /usr/share/wordlists/rockyou.txt -a md5
```

## Supported algorithms

`md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`

## How it works

`identify` maps a hash's character length to likely algorithms. `generate` runs
a string through the chosen hash function. `crack` streams a wordlist line by
line, hashing each candidate and comparing against the target — reporting the
plaintext and attempt count on a match.

## Tests

```bash
python3 -m pytest
```

> Educational and authorized use only. Crack hashes only in environments you are
> authorized to test, such as your own lab or a CTF.
