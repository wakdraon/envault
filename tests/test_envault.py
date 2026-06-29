"""Tests for envault — secure .env file manager."""

import json
import os
import tempfile
from pathlib import Path

import envault


# ---------------------------------------------------------------------------
# .env parsing / serialisation
# ---------------------------------------------------------------------------


class TestParseEnv:
    def test_simple(self):
        text = "FOO=bar\nBAZ=qux\n"
        env = envault.parse_env(text)
        assert env == {"FOO": "bar", "BAZ": "qux"}

    def test_quoted_values(self):
        text = 'A="hello world"\nB=\'single\'\n'
        env = envault.parse_env(text)
        assert env == {"A": "hello world", "B": "single"}

    def test_comments_and_blanks(self):
        text = "# comment\n\nFOO=bar\n# another\nBAZ=123\n"
        env = envault.parse_env(text)
        assert env == {"FOO": "bar", "BAZ": "123"}

    def test_empty_value(self):
        text = "EMPTY=\n"
        env = envault.parse_env(text)
        assert env == {"EMPTY": ""}


class TestSerialiseEnv:
    def test_roundtrip(self):
        original = {"A": "1", "B": "hello"}
        text = envault.serialise_env(original)
        parsed = envault.parse_env(text)
        assert parsed == original


# ---------------------------------------------------------------------------
# Encryption / Decryption
# ---------------------------------------------------------------------------


class TestCrypto:
    def test_roundtrip(self):
        plaintext = b"SECRET_KEY=abcdef1234567890\n"
        password = "test-password-123"
        encrypted = envault.encrypt_bytes(plaintext, password)
        decrypted = envault.decrypt_bytes(encrypted, password)
        assert decrypted == plaintext

    def test_wrong_password(self):
        plaintext = b"SECRET_KEY=abcdef1234567890\n"
        encrypted = envault.encrypt_bytes(plaintext, "correct-password")
        try:
            envault.decrypt_bytes(encrypted, "wrong-password")
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "decryption failed" in str(e)

    def test_bad_magic(self):
        try:
            envault.decrypt_bytes(b"NOTVALIDdata", "pw")
            assert False, "Should have raised ValueError"
        except ValueError as e:
            assert "bad magic" in str(e)

    def test_empty_plaintext(self):
        plaintext = b""
        password = "test"
        encrypted = envault.encrypt_bytes(plaintext, password)
        decrypted = envault.decrypt_bytes(encrypted, password)
        assert decrypted == plaintext

    def test_different_encryptions_differ(self):
        """Same plaintext + password should produce different ciphertext (random salt/nonce)."""
        plaintext = b"KEY=value\n"
        password = "pw"
        enc1 = envault.encrypt_bytes(plaintext, password)
        enc2 = envault.encrypt_bytes(plaintext, password)
        assert enc1 != enc2  # random salt/nonce


# ---------------------------------------------------------------------------
# File operations
# ---------------------------------------------------------------------------


class TestFileOps:
    def test_encrypt_decrypt_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            env_path.write_text("API_KEY=supersecret123456789\nDB_PASS=anothersecretvalue\n")
            enc_path = envault.encrypt_file(env_path, "testpassword")
            assert enc_path.exists()
            assert enc_path.suffix == ".enc"
            plaintext = envault.decrypt_file(enc_path, "testpassword")
            assert "API_KEY=supersecret123456789" in plaintext


# ---------------------------------------------------------------------------
# Rotate
# ---------------------------------------------------------------------------


class TestRotate:
    def test_rotate_changes_value(self):
        env = {"KEY": "oldvalue"}
        new_val = envault.rotate_secret(env, "KEY")
        assert env["KEY"] == new_val
        assert new_val != "oldvalue"
        assert len(new_val) == 32

    def test_rotate_custom_length(self):
        env = {"KEY": "old"}
        new_val = envault.rotate_secret(env, "KEY", length=64)
        assert len(new_val) == 64


# ---------------------------------------------------------------------------
# Init from template
# ---------------------------------------------------------------------------


class TestInit:
    def test_webapp_template(self):
        env = envault.init_env("webapp")
        assert "APP_NAME" in env
        assert "DATABASE_PASSWORD" in env
        assert env["DATABASE_PASSWORD"] != ""  # should be auto-filled

    def test_unknown_template(self):
        try:
            envault.init_env("nonexistent")
            assert False, "Should have raised ValueError"
        except ValueError:
            pass


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------


class TestAudit:
    def test_empty_secret(self):
        env = {"SECRET_KEY": ""}
        warnings = envault.audit_env(env)
        assert len(warnings) == 1
        assert "empty" in warnings[0]

    def test_weak_value(self):
        env = {"PASSWORD": "password"}
        warnings = envault.audit_env(env)
        assert len(warnings) >= 1

    def test_short_secret(self):
        env = {"API_SECRET": "short"}
        warnings = envault.audit_env(env)
        assert any("shorter than 16" in w for w in warnings)

    def test_strong_values(self):
        import secrets as _secrets
        env = {
            "SECRET_KEY": _secrets.token_urlsafe(32),
            "DB_PASSWORD": _secrets.token_urlsafe(32),
        }
        warnings = envault.audit_env(env)
        assert len(warnings) == 0

    def test_non_secret_key_ignored(self):
        env = {"APP_NAME": "myapp"}
        warnings = envault.audit_env(env)
        assert len(warnings) == 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class TestCLI:
    def test_init_command(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / ".env"
            envault.main(["init", "minimal", "-o", str(out_path)])
            assert out_path.exists()
            content = out_path.read_text()
            assert "APP_SECRET" in content

    def test_audit_clean(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            import secrets as _secrets
            env_path = Path(tmpdir) / ".env"
            env_path.write_text(f"API_KEY={_secrets.token_urlsafe(32)}\n")
            envault.main(["audit", str(env_path)])

    def test_rotate_command(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir) / ".env"
            env_path.write_text("SECRET=oldvalue12345678\n")
            envault.main(["rotate", str(env_path), "SECRET"])
            env = envault.parse_env(env_path.read_text())
            assert env["SECRET"] != "oldvalue12345678"
