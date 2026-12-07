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


@lru_cache
def _fernet() -> Fernet:
    key = env("PROXAVIUM_SECRET_KEY", "").strip()
    if not key:
        path = settings.data_dir / "secret.key"
        if path.exists():
            key = path.read_text().strip()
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
