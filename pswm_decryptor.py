#!/usr/bin/env python3
"""Decrypt Julynx/pswm vault files.

The pswm project encrypts vault text with cryptocode.encrypt(), which stores
four Base64 fields separated by "*": ciphertext, salt, nonce, and GCM tag.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path

try:
    from Cryptodome.Cipher import AES
except ImportError:  # pragma: no cover - depends on local package name
    from Crypto.Cipher import AES


SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
KEY_LENGTH = 32


class DecryptionError(ValueError):
    """Raised when the vault cannot be decrypted with the supplied password."""


@dataclass(frozen=True)
class VaultEntry:
    alias: str
    username: str
    password: str


def decrypt_cryptocode(encrypted_text: str, master_password: str) -> str:
    """Decrypt a string produced by cryptocode.encrypt()."""
    parts = encrypted_text.strip().split("*")
    if len(parts) != 4:
        raise DecryptionError("invalid cryptocode payload: expected 4 fields")

    try:
        cipher_text = base64.b64decode(parts[0])
        salt = base64.b64decode(parts[1])
        nonce = base64.b64decode(parts[2])
        tag = base64.b64decode(parts[3])
        key = hashlib.scrypt(
            master_password.encode(),
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            dklen=KEY_LENGTH,
        )
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(cipher_text, tag).decode("utf-8")
    except Exception as exc:
        raise DecryptionError("bad password or corrupt vault") from exc


def parse_pswm_vault(plain_text: str) -> list[VaultEntry]:
    """Parse pswm's tab-separated alias, username, password lines."""
    entries: list[VaultEntry] = []
    for line_number, line in enumerate(plain_text.splitlines(), start=1):
        if not line.strip():
            continue
        parts = line.rstrip("\n").split("\t")
        if len(parts) != 3:
            print(
                f"warning: skipped malformed line {line_number}",
                file=sys.stderr,
            )
            continue
        entries.append(VaultEntry(*parts))
    return entries


def find_password(encrypted_text: str, wordlist: Path) -> tuple[str, str]:
    """Try passwords from a newline-separated wordlist until one decrypts."""
    with wordlist.open("r", encoding="utf-8", errors="ignore") as handle:
        for candidate in handle:
            password = candidate.rstrip("\r\n")
            if not password:
                continue
            try:
                return password, decrypt_cryptocode(encrypted_text, password)
            except DecryptionError:
                continue

    raise DecryptionError(f"no password from {wordlist} decrypted the vault")


def format_table(entries: list[VaultEntry]) -> str:
    headers = ("Alias", "Username", "Password")
    rows = [(entry.alias, entry.username, entry.password) for entry in entries]
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in rows))
        if rows
        else len(headers[index])
        for index in range(3)
    ]

    def fmt(row: tuple[str, str, str]) -> str:
        return "  ".join(value.ljust(widths[index]) for index, value in enumerate(row))

    separator = "  ".join("-" * width for width in widths)
    return "\n".join([fmt(headers), separator, *(fmt(row) for row in rows)])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Decrypt a Julynx/pswm password vault.",
    )
    parser.add_argument(
        "vault",
        nargs="?",
        default="crypted_pswm",
        type=Path,
        help="encrypted pswm vault file (default: crypted_pswm)",
    )
    parser.add_argument(
        "-p",
        "--password",
        help="master password; prompts securely when omitted",
    )
    parser.add_argument(
        "-w",
        "--wordlist",
        type=Path,
        help="try newline-separated candidate master passwords",
    )
    parser.add_argument(
        "--raw",
        action="store_true",
        help="print decrypted pswm plaintext instead of a table",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print entries as JSON",
    )
    parser.add_argument(
        "--alias",
        help="print only one alias",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    encrypted_text = args.vault.read_text(encoding="utf-8").strip()

    try:
        if args.wordlist:
            password, plain_text = find_password(encrypted_text, args.wordlist)
            print(f"[+] master password: {password}", file=sys.stderr)
        else:
            password = args.password or getpass.getpass("[pswm] Master password: ")
            plain_text = decrypt_cryptocode(encrypted_text, password)
    except DecryptionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.raw:
        print(plain_text)
        return 0

    entries = parse_pswm_vault(plain_text)
    if args.alias:
        entries = [entry for entry in entries if entry.alias == args.alias]

    if args.json:
        print(json.dumps([entry.__dict__ for entry in entries], indent=2))
    elif entries:
        print(format_table(entries))
    else:
        print("No entries found.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
