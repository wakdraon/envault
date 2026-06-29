#!/usr/bin/env python3
"""envault — secure .env file manager (stdlib only)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import string
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAGIC = b"ENVAULT1"
KDF_ITERATIONS = 600_000
KEY_LEN = 32
SALT_LEN = 16
NONCE_LEN = 12

TEMPLATES: Dict[str, Dict[str, str]] = {
    "webapp": {
        "APP_NAME": "myapp",
        "APP_ENV": "development",
        "APP_SECRET": "",
        "APP_PORT": "8000",
        "DATABASE_URL": "postgres://user:password@localhost:5432/mydb",
        "DATABASE_PASSWORD": "",
        "REDIS_URL": "redis://localhost:6379/0",
        "SECRET_KEY": "",
    },
    "api": {
        "API_NAME": "myapi",
        "API_VERSION": "v1",
        "API_KEY": "",
        "API_SECRET": "",
        "JWT_SECRET": "",
        "CORS_ORIGINS": "*",
    },
    "minimal": {
        "APP_SECRET": "",
    },
}

EMPTY_SECRET_KEYS = re.compile(
    r"(SECRET|PASSWORD|TOKEN|KEY|CREDENTIAL|AUTH)", re.IGNORECASE
)

WEAK_PATTERNS: List[Tuple[str, str]] = [
    (r"^(password|secret|changeme|default|admin|root|123456|qwerty)$", "common weak value"),
    (r"^.{1,7}$", "too short (< 8 chars)"),
    (r"^(.)\1+$", "all same character"),
]


# ---------------------------------------------------------------------------
# Simple XOR-based stream cipher (stdlib only — no AES needed)
# We use HMAC-SHA256 in CTR-like mode for encryption + HMAC for auth.
# ---------------------------------------------------------------------------


def _derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from password using PBKDF2."""
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, KDF_ITERATIONS, dklen=KEY_LEN
    )


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings."""
    return bytes(x ^ y for x, y in zip(a, b))


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate a keystream using HMAC-SHA256 in counter mode."""
    out = b""
    counter = 0
    while len(out) < length:
        block_input = nonce + struct.pack(">Q", counter)
        block = hmac.new(key, block_input, hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    """Encrypt data with password-derived key. Returns envelope bytes."""
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = _derive_key(password, salt)
    stream = _keystream(key, nonce, len(plaintext))
    ciphertext = _xor_bytes(plaintext, stream)
    # HMAC over salt + nonce + ciphertext for authentication
    mac = hmac.new(key, salt + nonce + ciphertext, hashlib.sha256).digest()
    envelope = json.dumps({
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "mac": base64.b64encode(mac).decode(),
        "ct": base64.b64encode(ciphertext).decode(),
    }).encode("utf-8")
    return MAGIC + struct.pack(">I", len(envelope)) + envelope


def decrypt_bytes(data: bytes, password: str) -> bytes:
    """Decrypt envelope bytes with password. Raises ValueError on failure."""
    if not data.startswith(MAGIC):
        raise ValueError("not an envault file (bad magic)")
    offset = len(MAGIC)
    env_len = struct.unpack(">I", data[offset : offset + 4])[0]
    offset += 4
    envelope = json.loads(data[offset : offset + env_len])
    salt = base64.b64decode(envelope["salt"])
    nonce = base64.b64decode(envelope["nonce"])
    expected_mac = base64.b64decode(envelope["mac"])
    ciphertext = base64.b64decode(envelope["ct"])
    key = _derive_key(password, salt)
    mac = hmac.new(key, salt + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("decryption failed — wrong password or corrupted data")
    stream = _keystream(key, nonce, len(ciphertext))
    return _xor_bytes(ciphertext, stream)


# ---------------------------------------------------------------------------
# .env parsing / serialisation
# ---------------------------------------------------------------------------


def parse_env(text: str) -> Dict[str, str]:
    """Parse a .env file into a dict."""
    env: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        # Strip surrounding quotes
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        env[key] = value
    return env


def serialise_env(env: Dict[str, str]) -> str:
    """Serialise a dict back to .env format."""
    lines = [f"{k}={v}" for k, v in env.items()]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# File-level helpers
# ---------------------------------------------------------------------------


def encrypt_file(path: Path, password: str) -> Path:
    """Encrypt a .env file. Returns path to encrypted file."""
    plaintext = path.read_bytes()
    data = encrypt_bytes(plaintext, password)
    out_path = path.with_suffix(path.suffix + ".enc")
    out_path.write_bytes(data)
    return out_path


def decrypt_file(path: Path, password: str) -> str:
    """Decrypt an encrypted file. Returns the plaintext string."""
    data = path.read_bytes()
    return decrypt_bytes(data, password).decode("utf-8")


def rotate_secret(env: Dict[str, str], key_name: str, length: int = 32) -> str:
    """Generate a new random value for the given key."""
    alphabet = string.ascii_letters + string.digits + "-_"
    new_val = "".join(secrets.choice(alphabet) for _ in range(length))
    env[key_name] = new_val
    return new_val


def init_env(template: str) -> Dict[str, str]:
    """Return a dict from a built-in template, filling empty secrets."""
    if template not in TEMPLATES:
        raise ValueError(f"unknown template '{template}'. choose: {', '.join(TEMPLATES)}")
    env = dict(TEMPLATES[template])
    for k, v in env.items():
        if v == "" and EMPTY_SECRET_KEYS.search(k):
            env[k] = secrets.token_urlsafe(32)
    return env


def audit_env(env: Dict[str, str]) -> List[str]:
    """Return a list of human-readable warnings about weak values."""
    warnings: List[str] = []
    for key, val in env.items():
        if not val:
            if EMPTY_SECRET_KEYS.search(key):
                warnings.append(f"[WARN] {key} is empty")
            continue
        is_secret = bool(EMPTY_SECRET_KEYS.search(key))
        if is_secret:
            for pattern, reason in WEAK_PATTERNS:
                if re.match(pattern, val, re.IGNORECASE):
                    warnings.append(f"[WARN] {key} — {reason}: {val!r}")
                    break
            if len(val) < 16:
                warnings.append(f"[WARN] {key} — secret is shorter than 16 chars")
    return warnings


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _get_password(prompt: str = "Password: ") -> str:
    """Read password from tty (falls back to stdin)."""
    try:
        import getpass
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        print()
        sys.exit(1)


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        prog="envault",
        description="Secure .env file manager",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # encrypt
    p_enc = sub.add_parser("encrypt", help="Encrypt a .env file")
    p_enc.add_argument("file", type=Path, help="Path to .env file")

    # decrypt
    p_dec = sub.add_parser("decrypt", help="Decrypt an encrypted .env file")
    p_dec.add_argument("file", type=Path, help="Path to .env.enc file")
    p_dec.add_argument("-o", "--output", type=Path, default=None, help="Output path")

    # rotate
    p_rot = sub.add_parser("rotate", help="Rotate a secret value")
    p_rot.add_argument("file", type=Path, help="Path to .env file")
    p_rot.add_argument("key", help="Key to rotate")
    p_rot.add_argument("-l", "--length", type=int, default=32, help="New value length")

    # init
    p_init = sub.add_parser("init", help="Create .env from a template")
    p_init.add_argument("template", choices=list(TEMPLATES), help="Template name")
    p_init.add_argument("-o", "--output", type=Path, default=Path(".env"), help="Output path")

    # audit
    p_aud = sub.add_parser("audit", help="Audit .env for weak values")
    p_aud.add_argument("file", type=Path, help="Path to .env file")

    args = parser.parse_args(argv)

    if args.command == "encrypt":
        pw = _get_password()
        out = encrypt_file(args.file, pw)
        print(f"Encrypted -> {out}")

    elif args.command == "decrypt":
        pw = _get_password()
        text = decrypt_file(args.file, pw)
        out_path = args.output or args.file.with_suffix("")
        out_path.write_text(text)
        print(f"Decrypted -> {out_path}")

    elif args.command == "rotate":
        text = args.file.read_text()
        env = parse_env(text)
        if args.key not in env:
            print(f"Key '{args.key}' not found in {args.file}", file=sys.stderr)
            sys.exit(1)
        rotate_secret(env, args.key, args.length)
        args.file.write_text(serialise_env(env))
        print(f"Rotated {args.key}")

    elif args.command == "init":
        env = init_env(args.template)
        args.output.write_text(serialise_env(env))
        print(f"Created {args.output} from '{args.template}' template")

    elif args.command == "audit":
        text = args.file.read_text()
        env = parse_env(text)
        warnings = audit_env(env)
        if warnings:
            for w in warnings:
                print(w)
            print(f"\n{len(warnings)} warning(s) found.")
            sys.exit(1)
        else:
            print("No issues found.")


if __name__ == "__main__":
    main()
