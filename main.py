#!/usr/bin/env python3
"""Secure Password Vault CLI — Cryptographic generator and salted PBKDF2 local vault."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import os
import secrets
import sqlite3
import string
import sys
from pathlib import Path

DEFAULT_DB = Path(__file__).resolve().parent / "vault.db"


def generate_password(length: int = 16, include_symbols: bool = True) -> str:
    """Generate a cryptographically secure random password."""
    if length < 8:
        raise ValueError("Password length must be at least 8 characters.")
    lowercase = string.ascii_lowercase
    uppercase = string.ascii_uppercase
    digits = string.digits
    symbols = "!@#$%^&*()-_=+[]{}:;,.?" if include_symbols else ""
    pools = [lowercase, uppercase, digits] + ([symbols] if symbols else [])
    chars = [secrets.choice(pool) for pool in pools]
    all_chars = "".join(pools)
    chars.extend(secrets.choice(all_chars) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def _hash_secret(secret: str, salt: bytes | None = None) -> str:
    salt_bytes = salt if salt is not None else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt_bytes, 200_000)
    return f"{salt_bytes.hex()}:{digest.hex()}"


def _verify_secret(secret: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split(":", 1)
        salt_bytes = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except ValueError:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt_bytes, 200_000)
    return hmac.compare_digest(actual, expected)


def init_db(db_path: Path) -> sqlite3.Connection:
    """Initialize SQLite tables for master users and saved credentials."""
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            master_hash TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            service TEXT NOT NULL,
            account TEXT DEFAULT '',
            secret_value TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (username) REFERENCES users(username)
        )
        """
    )
    conn.commit()
    return conn


def authenticate(conn: sqlite3.Connection, username: str) -> bool:
    """Prompt for master password and verify against stored PBKDF2 hash."""
    row = conn.execute(
        "SELECT master_hash FROM users WHERE username = ?", (username,)
    ).fetchone()
    if not row:
        print(f"Error: User '{username}' not found. Run 'register' first.", file=sys.stderr)
        return False
    master_pw = getpass.getpass(f"Master password for {username}: ")
    if not _verify_secret(master_pw, row[0]):
        print("Authentication failed: invalid master password.", file=sys.stderr)
        return False
    return True


def cmd_generate(args: argparse.Namespace) -> int:
    for _ in range(args.count):
        print(generate_password(args.length, not args.no_symbols))
    return 0


def cmd_register(args: argparse.Namespace, db_path: Path) -> int:
    username = args.username or input("Choose username: ").strip()
    if not username:
        print("Error: Username cannot be empty.", file=sys.stderr)
        return 1
    pw1 = getpass.getpass("Set master password: ")
    pw2 = getpass.getpass("Confirm master password: ")
    if not pw1 or pw1 != pw2:
        print("Error: Passwords did not match or were empty.", file=sys.stderr)
        return 1
    with init_db(db_path) as conn:
        try:
            conn.execute(
                "INSERT INTO users (username, master_hash) VALUES (?, ?)",
                (username, _hash_secret(pw1)),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            print(f"Error: User '{username}' already exists.", file=sys.stderr)
            return 1
    print(f"Registered vault user '{username}'.")
    return 0


def cmd_add(args: argparse.Namespace, db_path: Path) -> int:
    with init_db(db_path) as conn:
        if not authenticate(conn, args.username):
            return 1
        service = args.service or input("Service / Website: ").strip()
        account = args.account or input("Account / Email (optional): ").strip()
        if args.auto:
            secret_value = generate_password(args.length, not args.no_symbols)
            print(f"Generated password: {secret_value}")
        else:
            secret_value = getpass.getpass("Password to store (leave blank to auto-generate): ")
            if not secret_value:
                secret_value = generate_password(args.length, not args.no_symbols)
                print(f"Generated password: {secret_value}")
        conn.execute(
            "INSERT INTO entries (username, service, account, secret_value) VALUES (?, ?, ?, ?)",
            (args.username, service, account, secret_value),
        )
        conn.commit()
    print(f"Saved entry for '{service}'.")
    return 0


def cmd_list(args: argparse.Namespace, db_path: Path) -> int:
    with init_db(db_path) as conn:
        if not authenticate(conn, args.username):
            return 1
        query = "SELECT id, service, account, secret_value, created_at FROM entries WHERE username = ?"
        params: list[str] = [args.username]
        if args.service:
            query += " AND LOWER(service) LIKE ?"
            params.append(f"%{args.service.lower()}%")
        rows = conn.execute(query + " ORDER BY id ASC", params).fetchall()
    if not rows:
        print("No saved entries found.")
        return 0
    print(f"\n{'ID':<4} {'Service':<22} {'Account':<24} {'Password':<20} Created")
    print("-" * 88)
    for entry_id, service, account, secret_value, created_at in rows:
        print(f"{entry_id:<4} {service[:21]:<22} {account[:23]:<24} {secret_value:<20} {created_at}")
    return 0


def cmd_delete(args: argparse.Namespace, db_path: Path) -> int:
    with init_db(db_path) as conn:
        if not authenticate(conn, args.username):
            return 1
        cur = conn.execute(
            "DELETE FROM entries WHERE id = ? AND username = ?",
            (args.id, args.username),
        )
        conn.commit()
    if cur.rowcount == 0:
        print(f"No entry with ID {args.id} for user '{args.username}'.")
        return 1
    print(f"Deleted entry {args.id}.")
    return 0


def interactive_menu(db_path: Path) -> int:
    print("Secure Password Vault CLI\n" + "=" * 26)
    while True:
        print("\n1. Generate Password\n2. Register User\n3. Save Entry\n4. List Entries\n5. Delete Entry\n6. Quit")
        choice = input("Select [1-6]: ").strip()
        if choice == "1":
            raw_len = input("Length [16]: ").strip()
            length = int(raw_len) if raw_len else 16
            sym = input("Include symbols? [Y/n]: ").strip().lower() != "n"
            print("Generated:", generate_password(length, sym))
        elif choice == "2":
            cmd_register(argparse.Namespace(username=None), db_path)
        elif choice == "3":
            user = input("Username: ").strip()
            cmd_add(argparse.Namespace(username=user, service=None, account=None, auto=False, length=16, no_symbols=False), db_path)
        elif choice == "4":
            user = input("Username: ").strip()
            filt = input("Filter service (optional): ").strip() or None
            cmd_list(argparse.Namespace(username=user, service=filt), db_path)
        elif choice == "5":
            user = input("Username: ").strip()
            entry_id = int(input("Entry ID to delete: ").strip())
            cmd_delete(argparse.Namespace(username=user, id=entry_id), db_path)
        elif choice == "6":
            return 0
        else:
            print("Invalid selection.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Secure Password Vault & Generator CLI")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB, help=f"SQLite vault path (default: {DEFAULT_DB.name})")
    sub = parser.add_subparsers(dest="command")

    p_gen = sub.add_parser("generate", help="Generate random password(s)")
    p_gen.add_argument("-l", "--length", type=int, default=16, help="Password length (min 8)")
    p_gen.add_argument("-c", "--count", type=int, default=1, help="Number of passwords")
    p_gen.add_argument("--no-symbols", action="store_true", help="Exclude special symbols")

    p_reg = sub.add_parser("register", help="Create a master vault user")
    p_reg.add_argument("-u", "--username", help="Username")

    p_add = sub.add_parser("add", help="Save a password entry to the vault")
    p_add.add_argument("-u", "--username", required=True, help="Vault username")
    p_add.add_argument("-s", "--service", help="Service/site name")
    p_add.add_argument("-a", "--account", default="", help="Account/email")
    p_add.add_argument("--auto", action="store_true", help="Auto-generate password without prompting")
    p_add.add_argument("-l", "--length", type=int, default=16, help="Generated password length")
    p_add.add_argument("--no-symbols", action="store_true", help="Exclude special symbols when generating")

    p_list = sub.add_parser("list", help="List saved vault entries")
    p_list.add_argument("-u", "--username", required=True, help="Vault username")
    p_list.add_argument("-s", "--service", help="Optional service name filter")

    p_del = sub.add_parser("delete", help="Delete a saved entry by ID")
    p_del.add_argument("-u", "--username", required=True, help="Vault username")
    p_del.add_argument("--id", type=int, required=True, help="Entry ID")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "generate":
        return cmd_generate(args)
    if args.command == "register":
        return cmd_register(args, args.db)
    if args.command == "add":
        return cmd_add(args, args.db)
    if args.command == "list":
        return cmd_list(args, args.db)
    if args.command == "delete":
        return cmd_delete(args, args.db)
    return interactive_menu(args.db)


if __name__ == "__main__":
    sys.exit(main())
