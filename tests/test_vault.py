"""Tests for the crypto/vault-file core (no CLI involved)."""

import json
import os

import pytest

from cellar.vault import (
    KdfParams,
    VaultNotFound,
    WrongPassword,
    create_vault,
    decrypt_entries,
    derive_key,
    encrypt_entries,
    load_vault,
    read_vault_file,
    save_entries,
    write_vault_atomic,
)

# Cheap scrypt params so the test suite stays fast — production defaults in
# vault.py are much higher cost, these are only for exercising the code path.
FAST_PARAMS = KdfParams(n=2, r=1, p=1)


def test_derive_key_is_deterministic_for_same_salt():
    salt = os.urandom(16)
    k1 = derive_key("hunter2", salt, FAST_PARAMS)
    k2 = derive_key("hunter2", salt, FAST_PARAMS)
    assert k1 == k2


def test_derive_key_differs_for_different_salt():
    k1 = derive_key("hunter2", os.urandom(16), FAST_PARAMS)
    k2 = derive_key("hunter2", os.urandom(16), FAST_PARAMS)
    assert k1 != k2


def test_encrypt_decrypt_round_trip():
    salt = os.urandom(16)
    entries = {"api-key": {"value": "demo-fake-value-123", "created_at": "t1", "updated_at": "t1"}}

    vault_file = encrypt_entries(entries, "correct horse", salt, FAST_PARAMS)
    decrypted = decrypt_entries(vault_file, "correct horse")

    assert decrypted == entries


def test_wrong_password_raises_cleanly():
    salt = os.urandom(16)
    entries = {"x": {"value": "demo-fake-value-123", "created_at": "t1", "updated_at": "t1"}}
    vault_file = encrypt_entries(entries, "right-password", salt, FAST_PARAMS)

    with pytest.raises(WrongPassword):
        decrypt_entries(vault_file, "wrong-password")


def test_tampered_ciphertext_raises_wrong_password():
    salt = os.urandom(16)
    vault_file = encrypt_entries({"x": {"value": "v", "created_at": "t", "updated_at": "t"}}, "pw", salt, FAST_PARAMS)
    # Flip a character in the token to simulate corruption/tampering.
    tampered = list(vault_file["ciphertext"])
    tampered[10] = "A" if tampered[10] != "A" else "B"
    vault_file["ciphertext"] = "".join(tampered)

    with pytest.raises(WrongPassword):
        decrypt_entries(vault_file, "pw")


def test_create_and_load_vault_round_trip(tmp_path):
    vault_path = tmp_path / "vault"
    create_vault(vault_path, "master-pw")

    entries, salt, params = load_vault(vault_path, "master-pw")

    assert entries == {}
    assert isinstance(salt, bytes)
    assert len(salt) == 16


def test_load_vault_missing_file_raises(tmp_path):
    with pytest.raises(VaultNotFound):
        load_vault(tmp_path / "nope", "pw")


def test_load_vault_wrong_password_raises(tmp_path):
    vault_path = tmp_path / "vault"
    create_vault(vault_path, "correct-pw")

    with pytest.raises(WrongPassword):
        load_vault(vault_path, "incorrect-pw")


def test_atomic_write_creates_no_leftover_temp_files(tmp_path):
    vault_path = tmp_path / "vault"
    vault_file = encrypt_entries({}, "pw", os.urandom(16), FAST_PARAMS)

    write_vault_atomic(vault_path, vault_file)

    leftovers = [p for p in tmp_path.iterdir() if p.name != "vault"]
    assert leftovers == []
    assert vault_path.exists()


def test_atomic_write_does_not_corrupt_existing_vault_on_failure(tmp_path, monkeypatch):
    vault_path = tmp_path / "vault"
    good_file = encrypt_entries({"a": {"value": "1", "created_at": "t", "updated_at": "t"}}, "pw", os.urandom(16), FAST_PARAMS)
    write_vault_atomic(vault_path, good_file)
    original_bytes = vault_path.read_bytes()

    # Simulate a crash after the temp file is written but before the atomic
    # rename completes: os.replace raising should leave the real vault file
    # byte-for-byte untouched, and should not leave a temp file lying around
    # either (write_vault_atomic cleans up on any exception).
    def boom(*args, **kwargs):
        raise OSError("simulated crash mid-write")

    monkeypatch.setattr(os, "replace", boom)

    bad_file = encrypt_entries({"a": {"value": "2", "created_at": "t2", "updated_at": "t2"}}, "pw", os.urandom(16), FAST_PARAMS)
    with pytest.raises(OSError):
        write_vault_atomic(vault_path, bad_file)

    assert vault_path.read_bytes() == original_bytes
    leftovers = [p for p in tmp_path.iterdir() if p.name != "vault"]
    assert leftovers == []


def test_save_entries_then_reload(tmp_path):
    vault_path = tmp_path / "vault"
    create_vault(vault_path, "pw")
    entries, salt, params = load_vault(vault_path, "pw")

    entries["note"] = {"value": "demo-fake-value-123", "created_at": "t1", "updated_at": "t1"}
    save_entries(vault_path, entries, "pw", salt, params)

    reloaded, _salt, _params = load_vault(vault_path, "pw")
    assert reloaded == entries


def test_rotate_password_round_trip(tmp_path):
    vault_path = tmp_path / "vault"
    create_vault(vault_path, "old-pw")
    entries, _salt, _params = load_vault(vault_path, "old-pw")
    entries["secret"] = {"value": "demo-fake-value-123", "created_at": "t1", "updated_at": "t1"}
    save_entries(vault_path, entries, "old-pw", _salt, _params)

    # Rotate: decrypt with old password, re-encrypt with a new salt + password.
    entries, old_salt, old_params = load_vault(vault_path, "old-pw")
    new_salt = os.urandom(16)
    save_entries(vault_path, entries, "new-pw", new_salt)

    with pytest.raises(WrongPassword):
        load_vault(vault_path, "old-pw")

    reloaded, _s, _p = load_vault(vault_path, "new-pw")
    assert reloaded == entries


def test_vault_file_on_disk_is_valid_json_with_expected_shape(tmp_path):
    vault_path = tmp_path / "vault"
    create_vault(vault_path, "pw")

    raw = read_vault_file(vault_path)
    assert set(raw.keys()) == {"kdf", "ciphertext"}
    assert raw["kdf"]["name"] == "scrypt"
    assert "salt" in raw["kdf"]
    # ciphertext must not contain plaintext entry data anywhere
    assert "demo" not in raw["ciphertext"]


def test_vault_file_never_stores_plaintext_value(tmp_path):
    vault_path = tmp_path / "vault"
    create_vault(vault_path, "pw")
    entries, salt, params = load_vault(vault_path, "pw")
    entries["x"] = {"value": "super-secret-plaintext-marker", "created_at": "t", "updated_at": "t"}
    save_entries(vault_path, entries, "pw", salt, params)

    raw_bytes = vault_path.read_bytes()
    assert b"super-secret-plaintext-marker" not in raw_bytes
