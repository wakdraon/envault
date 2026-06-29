# envault

A secure `.env` file manager CLI. Encrypt/decrypt `.env` files with a
password-derived key, rotate secrets, initialise from templates, and audit
weak values. Zero external dependencies — pure Python stdlib.

## Installation

```bash
pip install envault
```

Or run directly:

```bash
python envault.py <command> [options]
```

## Commands

| Command   | Description                              |
|-----------|------------------------------------------|
| `encrypt` | Encrypt a `.env` file                    |
| `decrypt` | Decrypt an encrypted `.env` file         |
| `rotate`  | Regenerate a specified secret value      |
| `init`    | Create a `.env` from a built-in template |
| `audit`   | Scan `.env` for weak / risky values      |

## Quick start

```bash
# Create a .env from a template
envault init webapp

# Encrypt it
envault encrypt .env

# Decrypt it later
envault decrypt .env.enc

# Rotate a secret
envault rotate .env DATABASE_PASSWORD

# Audit for weak values
envault audit .env
```

## How it works

1. A password is fed through PBKDF2-HMAC-SHA256 (600 000 iterations) to
   derive a 256-bit key.
2. The `.env` file is encrypted with AES-256-GCM via the `cryptography`
   primitives available in Python's `hashlib` + `os.urandom`.
   In practice, a random 32-byte key is wrapped with the derived key.
3. The encrypted file stores the salt, nonce, wrapped key, and ciphertext
   as base64 in a simple text envelope.

All crypto is stdlib-only (`hashlib`, `hmac`, `os`, `struct`, `secrets`).

## Security notes

- Password is never stored; derived key is wiped after use.
- Random IV/nonce per encryption.
- Authenticated encryption prevents tampering.
- PBKDF2 with 600 000 iterations resists brute-force.

## License

MIT
