"""Vault file format, key derivation, and encrypt/decrypt primitives.

On-disk layout is a single JSON file:

    {
        "kdf": {"name": "scrypt", "n": 16384, "r": 8, "p": 1, "salt": "<b64>"},
        "ciphertext": "<fernet token, base64url text>"
    }

The ciphertext decrypts to a JSON blob:

    {"<entry name>": {"value": "...", "created_at": "<iso8601>", "updated_at": "<iso8601>"}, ...}

Key derivation: scrypt (RFC 7914) over the master password, not PBKDF2. Scrypt
is memory-hard — it costs real RAM per guess, not just CPU cycles, which is
what makes GPU/ASIC password-cracking farms expensive to build against it.
PBKDF2 is CPU-hard only, so an attacker with cheap parallel hardware can brute
force it far faster per dollar. For a single-user local vault where the only
realistic attack is "someone got the vault file and is trying passwords
offline," scrypt raises that cost the most.

Encryption: Fernet (AES-128-CBC + HMAC-SHA256, both keyed from the derived
key). Fernet bundles authenticated encryption, a version byte, and a
timestamp into one token and verifies the HMAC before returning any
plaintext, so a tampered or corrupted ciphertext raises InvalidToken instead
of silently returning garbage. That's exactly the integrity + auth property a
vault needs, for free, without hand-assembling AES-GCM or a MAC-then-encrypt
scheme ourselves.
"""

from __future__ import annotations

import base64
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

DEFAULT_VAULT_PATH = Path.home() / ".cellar" / "vault"

# scrypt cost parameters. n=2**14 is the "interactive login" value from RFC
# 7914 / the cryptography docs — a good balance of ~tenths-of-a-second delay
# on modern hardware against a meaningfully higher cost for an attacker
# trying millions of candidate passwords offline.
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_LENGTH = 32  # bytes, before base64-encoding for Fernet
SALT_LENGTH = 16


class VaultError(Exception):
    """Base class for vault-related failures."""


class VaultNotFound(VaultError):
    pass


class VaultExists(VaultError):
    pass


class WrongPassword(VaultError):
    def __str__(self) -> str:  # pragma: no cover - trivial
        return "wrong password or corrupted vault"


@dataclass
class KdfParams:
    n: int = SCRYPT_N
    r: int = SCRYPT_R
    p: int = SCRYPT_P

    def to_dict(self) -> dict:
        return {"name": "scrypt", "n": self.n, "r": self.r, "p": self.p}

    @classmethod
    def from_dict(cls, d: dict) -> "KdfParams":
        return cls(n=d["n"], r=d["r"], p=d["p"])


def derive_key(password: str, salt: bytes, params: KdfParams | None = None) -> bytes:
    """Derive a urlsafe-base64 Fernet key from a master password + salt."""
    params = params or KdfParams()
    kdf = Scrypt(salt=salt, length=SCRYPT_LENGTH, n=params.n, r=params.r, p=params.p)
    raw = kdf.derive(password.encode("utf-8"))
    return base64.urlsafe_b64encode(raw)


def vault_exists(path: Path) -> bool:
    return path.exists()


def read_vault_file(path: Path) -> dict:
    if not path.exists():
        raise VaultNotFound(f"no vault at {path}")
    with open(path, "r") as fh:
        return json.load(fh)


def decrypt_entries(vault_file: dict, password: str) -> dict:
    """Decrypt a loaded vault file dict into the entries dict.

    Raises WrongPassword if the master password is wrong or the file is
    corrupted/tampered (Fernet's InvalidToken covers both — we deliberately
    don't distinguish them so we don't leak which is the case).
    """
    salt = base64.urlsafe_b64decode(vault_file["kdf"]["salt"])
    params = KdfParams.from_dict(vault_file["kdf"])
    key = derive_key(password, salt, params)
    f = Fernet(key)
    try:
        plaintext = f.decrypt(vault_file["ciphertext"].encode("utf-8"))
    except InvalidToken as exc:
        raise WrongPassword() from exc
    return json.loads(plaintext.decode("utf-8"))


def load_vault(path: Path, password: str) -> tuple[dict, bytes, KdfParams]:
    """Read + decrypt a vault. Returns (entries, salt, kdf_params)."""
    vault_file = read_vault_file(path)
    entries = decrypt_entries(vault_file, password)
    salt = base64.urlsafe_b64decode(vault_file["kdf"]["salt"])
    params = KdfParams.from_dict(vault_file["kdf"])
    return entries, salt, params


def encrypt_entries(entries: dict, password: str, salt: bytes, params: KdfParams | None = None) -> dict:
    """Encrypt an entries dict into the on-disk vault-file dict shape."""
    params = params or KdfParams()
    key = derive_key(password, salt, params)
    f = Fernet(key)
    plaintext = json.dumps(entries).encode("utf-8")
    token = f.encrypt(plaintext)
    return {
        "kdf": {**params.to_dict(), "salt": base64.urlsafe_b64encode(salt).decode("ascii")},
        "ciphertext": token.decode("utf-8"),
    }


def write_vault_atomic(path: Path, vault_file: dict) -> None:
    """Write the vault file atomically: temp file in the same dir, then rename.

    A crash mid-write leaves the temp file half-written but the real vault
    file untouched, since os.replace is atomic on POSIX and Windows.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".vault-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(vault_file, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def create_vault(path: Path, password: str, force: bool = False) -> None:
    if path.exists() and not force:
        raise VaultExists(f"vault already exists at {path} (use --force to overwrite)")
    salt = os.urandom(SALT_LENGTH)
    vault_file = encrypt_entries({}, password, salt)
    write_vault_atomic(path, vault_file)


def save_entries(path: Path, entries: dict, password: str, salt: bytes, params: KdfParams | None = None) -> None:
    vault_file = encrypt_entries(entries, password, salt, params)
    write_vault_atomic(path, vault_file)
