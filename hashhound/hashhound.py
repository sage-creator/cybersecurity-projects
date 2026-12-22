#!/usr/bin/env python3
"""HashHound - identify, generate, and crack hashes with a wordlist.

Educational and authorized use only. Crack hashes only in environments you
are authorized to test, such as your own lab or a CTF.
"""

import argparse
import hashlib
import sys
from pathlib import Path

# Hex-digest length -> likely algorithms of that length.
LENGTH_TO_ALGOS = {
    32: ["MD5"],
    40: ["SHA-1"],
    56: ["SHA-224"],
    64: ["SHA-256"],
    96: ["SHA-384"],
    128: ["SHA-512"],
}

HASH_FUNCS = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
    "sha224": hashlib.sha224,
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
}


def identify(hash_value):
    """Return a list of likely algorithm names for a hex hash string."""
    h = hash_value.strip()
    if not all(c in "0123456789abcdefABCDEF" for c in h):
        return ["unknown (not hexadecimal)"]
    return LENGTH_TO_ALGOS.get(len(h), ["unknown"])


def hash_string(text, algorithm):
    """Return the hex digest of text under the named algorithm."""
    func = HASH_FUNCS.get(algorithm)
    if func is None:
        raise ValueError(f"unsupported algorithm: {algorithm}")
    return func(text.encode()).hexdigest()


def crack(target_hash, wordlist_path, algorithm, progress=None):
    """Try each word in the wordlist. Return (plaintext, attempts) or (None, attempts)."""
    func = HASH_FUNCS.get(algorithm)
    if func is None:
        raise ValueError(f"unsupported algorithm: {algorithm}")
    target = target_hash.strip().lower()

    attempts = 0
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            word = line.rstrip("\n")
            if not word:
                continue
            attempts += 1
            if func(word.encode()).hexdigest() == target:
                return word, attempts
            if progress and attempts % 100_000 == 0:
                progress(attempts)
    return None, attempts


def cmd_identify(args):
    guesses = identify(args.hash)
    print(f"  hash   : {args.hash.strip()}")
    print(f"  length : {len(args.hash.strip())} chars")
    print(f"  likely : {', '.join(guesses)}")


def cmd_generate(args):
    digest = hash_string(args.text, args.algorithm)
    print(f"  {args.algorithm.upper()}({args.text!r}) = {digest}")


def cmd_crack(args):
    if not Path(args.wordlist).exists():
        print(f"[!] Wordlist not found: {args.wordlist}", file=sys.stderr)
        sys.exit(1)
    print(f"  algorithm : {args.algorithm.upper()}")
    print(f"  target    : {args.hash.strip().lower()}")
    print(f"  wordlist  : {args.wordlist}")

    def progress(n):
        print(f"  ... tried {n:,} words", end="\r", flush=True)

    plaintext, attempts = crack(args.hash, args.wordlist, args.algorithm, progress)
    if plaintext is not None:
        print(f"\n  [+] CRACKED after {attempts:,} attempt(s): {plaintext!r}")
    else:
        print(f"\n  [-] Not found after {attempts:,} attempt(s).")
        sys.exit(2)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="hashhound",
        description="HashHound - identify, generate, and crack hashes",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python3 hashhound.py identify 5f4dcc3b5aa765d61d8327deb882cf99\n"
            "  python3 hashhound.py generate 'password123' -a sha256\n"
            "  python3 hashhound.py crack 5f4dcc3b5aa765d61d8327deb882cf99 rockyou.txt -a md5\n"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_id = sub.add_parser("identify", help="guess the hash type from its length")
    p_id.add_argument("hash")
    p_id.set_defaults(func=cmd_identify)

    p_gen = sub.add_parser("generate", help="hash a string")
    p_gen.add_argument("text")
    p_gen.add_argument("-a", "--algorithm", default="sha256", choices=HASH_FUNCS)
    p_gen.set_defaults(func=cmd_generate)

    p_crack = sub.add_parser("crack", help="crack a hash with a wordlist")
    p_crack.add_argument("hash")
    p_crack.add_argument("wordlist")
    p_crack.add_argument("-a", "--algorithm", default="md5", choices=HASH_FUNCS)
    p_crack.set_defaults(func=cmd_crack)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
