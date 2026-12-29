"""Saved accounts (the ARM account list), encrypted for your Windows account (DPAPI).

Each account keeps its own Windscribe session, so switching between accounts needs no password
and no puzzle until that session expires. ARM stored the list as plain-text JSON; here the same
fields are encrypted, and an existing arm_data.json can be imported.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import uuid
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Callable, Optional

from paths import SETTINGS_PATH, VAULT_PATH
from platform_utils import write_private

log = logging.getLogger("accounts")


def _dpapi(data: bytes, protect: bool) -> bytes:
    from secrets_store import _crypt
    return _crypt(data, protect)


@dataclass
class Account:
    uid: str
    user: str = ""
    password: str = ""           # optional: only what you type on the Accounts screen
    email: str = ""
    session_auth_hash: str = ""  # empty = sign in needed
    proxy_username: str = ""
    proxy_password: str = ""
    traffic_used: int = 0
    traffic_max: Optional[int] = None  # None = never checked, -1 = unlimited
    checked_at: float = 0.0

    @property
    def signed_in(self) -> bool:
        return bool(self.session_auth_hash)


class Vault:
    """Thread-safe list of accounts. Every change is written to disk at once."""

    def __init__(self, path: Path = VAULT_PATH, crypt: Callable[[bytes, bool], bytes] = _dpapi):
        self.path, self._crypt = path, crypt
        self._lock = threading.RLock()
        self.accounts: list = []
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            names = {f.name for f in fields(Account)}
            rows = json.loads(self._crypt(self.path.read_bytes(), False))
            self.accounts = [Account(**{k: v for k, v in r.items() if k in names}) for r in rows]
        except Exception:  # noqa: BLE001 - keep the unreadable file instead of overwriting it
            log.exception("Could not read the account list")
            try:
                os.replace(self.path, self.path.with_suffix(".bad"))
            except OSError:
                pass

    def save(self) -> None:
        with self._lock:
            try:
                blob = self._crypt(json.dumps([asdict(a) for a in self.accounts]).encode(), True)
                write_private(self.path, blob)  # never leaves a half-written list
            except Exception:  # noqa: BLE001
                log.exception("Could not save the account list")

    def add(self, user: str = "", password: str = "", email: str = "") -> Account:
        with self._lock:
            acc = Account(uuid.uuid4().hex, user, password, email)
            self.accounts.append(acc)
            self.save()
            return acc

    def remove(self, acc: Account) -> None:
        with self._lock:
            if acc in self.accounts:
                self.accounts.remove(acc)
                self.save()

    def get(self, uid: str) -> Optional[Account]:
        return next((a for a in self.accounts if a.uid == uid), None)

    def find_user(self, user: str) -> Optional[Account]:
        key = user.strip().lower()
        return next((a for a in self.accounts if key and a.user.strip().lower() == key), None)

    def import_arm(self, path: Path) -> int:
        """Add the accounts from ARM's arm_data.json. Returns how many were new."""
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        added = 0
        for row in data.get("accounts") or []:
            user = str(row.get("user") or "").strip()
            if user and not self.find_user(user):
                self.add(user, str(row.get("password") or ""), str(row.get("email") or ""))
                added += 1
        return added


DEFAULT_SETTINGS = {"protocol": "", "net_mode": "auto", "last_mode": "plain", "dark": True, "warn_mb": 500, "cli_folder": r"C:\Program Files\Windscribe"}


class Settings(dict):
    def __init__(self, path: Path = SETTINGS_PATH):
        super().__init__(DEFAULT_SETTINGS)
        self.path = path
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            self.update({k: v for k, v in data.items() if k in DEFAULT_SETTINGS})
        except (OSError, ValueError, AttributeError):
            pass

    def put(self, key: str, value) -> None:
        self[key] = value
        try:
            self.path.write_text(json.dumps(self, indent=2), encoding="utf-8")
        except OSError:
            log.warning("Could not save settings", exc_info=True)
