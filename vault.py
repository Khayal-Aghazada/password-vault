"""Encrypted vault storage.

File format (JSON):
    {
      "version": 1,
      "kdf": {"name": "argon2id", "salt": b64, "iterations": int,
              "memory_cost": int, "lanes": int},
      "nonce": b64,
      "ciphertext": b64      # AES-256-GCM of the entries JSON
    }

The master password is never stored. Argon2id turns it into a 256-bit key;
AES-GCM both encrypts the entries and detects any tampering / wrong password.
The header (version + KDF params) is authenticated as associated data, so it
cannot be altered without detection either.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import time
import uuid
from dataclasses import dataclass, field, asdict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

VERSION = 1
# OWASP-recommended range: 64 MiB memory, 3 passes, 4 lanes.
DEFAULT_KDF = {"iterations": 3, "memory_cost": 64 * 1024, "lanes": 4}


class WrongPassword(Exception):
    """Raised when the master password is wrong or the file was tampered with."""


class VaultFormatError(Exception):
    """Raised when the vault file is unreadable or an unsupported version."""


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def derive_key(password: str, salt: bytes, iterations: int, memory_cost: int, lanes: int) -> bytes:
    kdf = Argon2id(
        salt=salt,
        length=32,
        iterations=iterations,
        lanes=lanes,
        memory_cost=memory_cost,
    )
    return kdf.derive(password.encode("utf-8"))


@dataclass
class Entry:
    name: str
    username: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created: float = field(default_factory=time.time)
    updated: float = field(default_factory=time.time)


class Vault:
    """An unlocked vault. Holds the derived key in memory while open."""

    def __init__(self, path: str, key: bytes, kdf_params: dict, entries: list[Entry]):
        self.path = path
        self._key = key
        self._kdf = kdf_params
        self.entries = entries

    # ---------- creation / opening ----------

    @staticmethod
    def exists(path: str) -> bool:
        return os.path.isfile(path)

    @classmethod
    def create(cls, path: str, master_password: str) -> "Vault":
        if os.path.exists(path):
            raise FileExistsError(path)
        salt = secrets.token_bytes(16)
        kdf = {"name": "argon2id", "salt": _b64e(salt), **DEFAULT_KDF}
        key = derive_key(master_password, salt, **DEFAULT_KDF)
        vault = cls(path, key, kdf, [])
        vault.save()
        return vault

    @classmethod
    def open(cls, path: str, master_password: str) -> "Vault":
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if data.get("version") != VERSION:
                raise VaultFormatError(f"Unsupported vault version: {data.get('version')}")
            kdf = data["kdf"]
            if kdf.get("name") != "argon2id":
                raise VaultFormatError(f"Unsupported KDF: {kdf.get('name')}")
            salt = _b64d(kdf["salt"])
            nonce = _b64d(data["nonce"])
            ciphertext = _b64d(data["ciphertext"])
        except (KeyError, ValueError, TypeError) as e:
            raise VaultFormatError(f"Vault file is corrupted: {e}") from e

        key = derive_key(master_password, salt, kdf["iterations"], kdf["memory_cost"], kdf["lanes"])
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, cls._aad(kdf))
        except InvalidTag:
            raise WrongPassword("Wrong master password (or the vault file was modified).")

        payload = json.loads(plaintext.decode("utf-8"))
        entries = [Entry(**e) for e in payload.get("entries", [])]
        return cls(path, key, kdf, entries)

    # ---------- persistence ----------

    @staticmethod
    def _aad(kdf: dict) -> bytes:
        header = {"version": VERSION, "kdf": kdf}
        return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def save(self) -> None:
        payload = json.dumps({"entries": [asdict(e) for e in self.entries]}).encode("utf-8")
        nonce = secrets.token_bytes(12)  # fresh nonce on every save
        ciphertext = AESGCM(self._key).encrypt(nonce, payload, self._aad(self._kdf))
        data = {
            "version": VERSION,
            "kdf": self._kdf,
            "nonce": _b64e(nonce),
            "ciphertext": _b64e(ciphertext),
        }
        # Atomic write: never leave a half-written vault behind.
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def change_master_password(self, new_password: str) -> None:
        salt = secrets.token_bytes(16)
        params = {k: self._kdf[k] for k in ("iterations", "memory_cost", "lanes")}
        self._key = derive_key(new_password, salt, **params)
        self._kdf = {"name": "argon2id", "salt": _b64e(salt), **params}
        self.save()

    def verify_master_password(self, password: str) -> bool:
        salt = _b64d(self._kdf["salt"])
        key = derive_key(password, salt, self._kdf["iterations"], self._kdf["memory_cost"], self._kdf["lanes"])
        return secrets.compare_digest(key, self._key)

    def lock(self) -> None:
        """Drop the key and decrypted entries from this object."""
        self._key = b""
        self.entries = []

    # ---------- entry operations ----------

    def add(self, entry: Entry) -> None:
        self.entries.append(entry)
        self.save()

    def update(self, entry: Entry) -> None:
        entry.updated = time.time()
        for i, e in enumerate(self.entries):
            if e.id == entry.id:
                self.entries[i] = entry
                break
        else:
            self.entries.append(entry)
        self.save()

    def delete(self, entry_id: str) -> None:
        self.entries = [e for e in self.entries if e.id != entry_id]
        self.save()

    def search(self, query: str) -> list[Entry]:
        q = query.strip().lower()
        items = sorted(self.entries, key=lambda e: e.name.lower())
        if not q:
            return items
        return [e for e in items if q in e.name.lower() or q in e.username.lower() or q in e.url.lower()]
