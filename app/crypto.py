"""Encryption of secrets stored in the database (DNS API keys, TOTP secrets).

The key is NOT in the database: it lives in PROXAVIUM_SECRET_KEY or in <data>/secret.key
(created on first start). A database dump alone therefore reveals no API keys. If the key is
lost, DNS credentials and 2FA have to be set up again – so back up secret.key as well!"""
from __future__ import annotations

import json
import os
from functools import lru_cache

from cryptography.fernet import Fernet, InvalidToken

from .config import env, settings
from .i18n import _


class SecretError(Exception):
    pass


# Cleared at startup when secret.key is missing although encrypted data exists (e.g. after an
# incomplete restore): a fresh key would make the stored secrets unreadable for good.
_may_generate = True


def forbid_new_key(forbid: bool = True) -> bool:
    """Forbid (or allow again) generating a key; returns the previous setting."""
    global _may_generate
    previous, _may_generate = not _may_generate, not forbid
    return previous


def key_source() -> str:
    """Where the key comes from: "env", "file" or "" (none yet)."""
    if env("PROXAVIUM_SECRET_KEY", "").strip():
        return "env"
    return "file" if (settings.data_dir / "secret.key").exists() else ""


def reload_key() -> None:
    """Forget the cached key so that the next use reads it again."""
    _fernet.cache_clear()


@lru_cache
def _fernet() -> Fernet:
    key = env("PROXAVIUM_SECRET_KEY", "").strip()
    if not key:
        path = settings.data_dir / "secret.key"
        if path.exists():
            key = path.read_text().strip()
        elif not _may_generate:
            raise SecretError(_("secret.key fehlt, obwohl verschlüsselte Daten gespeichert sind – "
                                "Datei aus der Sicherung zurückspielen oder PROXAVIUM_SECRET_KEY setzen."))
        else:
            settings.data_dir.mkdir(parents=True, exist_ok=True)
            key = Fernet.generate_key().decode()
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(key + "\n")
    try:
        return Fernet(key.encode())
    except ValueError as e:
        raise SecretError(_("PROXAVIUM_SECRET_KEY bzw. secret.key ist ungültig")) from e


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as e:
        raise SecretError(_("Gespeichertes Geheimnis lässt sich nicht entschlüsseln – "
                            "wurde secret.key bzw. PROXAVIUM_SECRET_KEY geändert?")) from e


def encrypt_json(data: dict) -> str:
    return encrypt(json.dumps(data))


def decrypt_json(token: str) -> dict:
    return json.loads(decrypt(token))
