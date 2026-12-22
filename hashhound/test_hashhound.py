"""Tests for hashhound identify, generate, and crack."""

import hashlib

import pytest

import hashhound


def test_identify_md5():
    assert "MD5" in hashhound.identify("5f4dcc3b5aa765d61d8327deb882cf99")


def test_identify_sha256():
    digest = hashlib.sha256(b"x").hexdigest()
    assert "SHA-256" in hashhound.identify(digest)


def test_identify_non_hex():
    assert "unknown (not hexadecimal)" in hashhound.identify("not-a-hash!!")


def test_hash_string_matches_hashlib():
    assert hashhound.hash_string("password", "md5") == hashlib.md5(b"password").hexdigest()
    assert hashhound.hash_string("password", "sha256") == hashlib.sha256(b"password").hexdigest()


def test_hash_string_bad_algorithm():
    with pytest.raises(ValueError):
        hashhound.hash_string("x", "sha3")


def test_crack_finds_word(tmp_path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("apple\nbanana\npassword\ncherry\n")
    target = hashlib.md5(b"password").hexdigest()
    plaintext, attempts = hashhound.crack(target, str(wordlist), "md5")
    assert plaintext == "password"
    assert attempts == 3


def test_crack_miss(tmp_path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("apple\nbanana\n")
    target = hashlib.md5(b"notinlist").hexdigest()
    plaintext, attempts = hashhound.crack(target, str(wordlist), "md5")
    assert plaintext is None
    assert attempts == 2


def test_crack_is_case_insensitive_on_target(tmp_path):
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("secret\n")
    target = hashlib.sha1(b"secret").hexdigest().upper()
    plaintext, _ = hashhound.crack(target, str(wordlist), "sha1")
    assert plaintext == "secret"
