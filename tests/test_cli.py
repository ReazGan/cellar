"""CLI integration tests via click's CliRunner — no real prompts, no clipboard."""

import pytest
from click.testing import CliRunner

from cellar.cli import main
from cellar.vault import KdfParams

# Speed up every CLI test: patch the module-level scrypt defaults used by
# cellar.vault so init/add/get/etc. don't pay real scrypt cost per test.
FAST_PARAMS = KdfParams(n=2, r=1, p=1)


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    import cellar.vault as vault_mod

    # create_vault/rotate call encrypt_entries with params=None, which falls
    # back to the real (slow, secure) scrypt defaults. Wrap it so tests use
    # cheap params instead — cli.py looked up create_vault/load_vault/
    # save_entries by name at import time, but those functions still call
    # vault.encrypt_entries via the module's own global lookup, so patching
    # the attribute on vault_mod is visible to them without re-importing cli.
    original_encrypt_entries = vault_mod.encrypt_entries

    def patched_encrypt_entries(entries, password, salt, params=None):
        return original_encrypt_entries(entries, password, salt, params or FAST_PARAMS)

    monkeypatch.setattr(vault_mod, "encrypt_entries", patched_encrypt_entries)
    yield


def _vault_args(tmp_path):
    return ["--vault-path", str(tmp_path / "vault")]


def test_init_creates_vault(tmp_path):
    runner = CliRunner()
    result = runner.invoke(main, ["init", *_vault_args(tmp_path)], input="pw123\npw123\n")

    assert result.exit_code == 0, result.output
    assert (tmp_path / "vault").exists()
    assert "vault created" in result.output


def test_init_mismatched_passwords_fails(tmp_path):
    runner = CliRunner()
    result = runner.invoke(main, ["init", *_vault_args(tmp_path)], input="pw123\ndifferent\n")

    assert result.exit_code != 0
    assert not (tmp_path / "vault").exists()


def test_init_refuses_to_overwrite_without_force(tmp_path):
    runner = CliRunner()
    runner.invoke(main, ["init", *_vault_args(tmp_path)], input="pw123\npw123\n")

    result = runner.invoke(main, ["init", *_vault_args(tmp_path)], input="pw456\npw456\n")

    assert result.exit_code != 0
    assert "already exists" in result.output


def test_init_overwrite_with_force(tmp_path):
    runner = CliRunner()
    runner.invoke(main, ["init", *_vault_args(tmp_path)], input="pw123\npw123\n")

    result = runner.invoke(main, ["init", "--force", *_vault_args(tmp_path)], input="pw456\npw456\n")

    assert result.exit_code == 0, result.output


def test_add_and_get_round_trip(tmp_path):
    runner = CliRunner()
    runner.invoke(main, ["init", *_vault_args(tmp_path)], input="pw123\npw123\n")

    add_result = runner.invoke(main, ["add", "api-key", *_vault_args(tmp_path)], input="pw123\ndemo-fake-value-123\n")
    assert add_result.exit_code == 0, add_result.output

    get_result = runner.invoke(main, ["get", "api-key", *_vault_args(tmp_path)], input="pw123\n")
    assert get_result.exit_code == 0, get_result.output
    assert "demo-fake-value-123" in get_result.output


def test_get_wrong_password_fails_cleanly(tmp_path):
    runner = CliRunner()
    runner.invoke(main, ["init", *_vault_args(tmp_path)], input="pw123\npw123\n")
    runner.invoke(main, ["add", "api-key", *_vault_args(tmp_path)], input="pw123\ndemo-fake-value-123\n")

    result = runner.invoke(main, ["get", "api-key", *_vault_args(tmp_path)], input="wrong-password\n")

    assert result.exit_code != 0
    assert "wrong password or corrupted vault" in result.output
    assert "Traceback" not in result.output
    assert "demo-fake-value-123" not in result.output


def test_get_missing_entry_fails_cleanly(tmp_path):
    runner = CliRunner()
    runner.invoke(main, ["init", *_vault_args(tmp_path)], input="pw123\npw123\n")

    result = runner.invoke(main, ["get", "nonexistent", *_vault_args(tmp_path)], input="pw123\n")

    assert result.exit_code != 0
    assert "no entry named" in result.output


def test_list_never_exposes_values(tmp_path):
    runner = CliRunner()
    runner.invoke(main, ["init", *_vault_args(tmp_path)], input="pw123\npw123\n")
    runner.invoke(main, ["add", "api-key", *_vault_args(tmp_path)], input="pw123\ndemo-fake-value-123\n")

    result = runner.invoke(main, ["list", *_vault_args(tmp_path)], input="pw123\n")

    assert result.exit_code == 0, result.output
    assert "api-key" in result.output
    assert "demo-fake-value-123" not in result.output


def test_rm_removes_entry_after_confirm(tmp_path):
    runner = CliRunner()
    runner.invoke(main, ["init", *_vault_args(tmp_path)], input="pw123\npw123\n")
    runner.invoke(main, ["add", "api-key", *_vault_args(tmp_path)], input="pw123\ndemo-fake-value-123\n")

    rm_result = runner.invoke(main, ["rm", "api-key", *_vault_args(tmp_path)], input="pw123\ny\n")
    assert rm_result.exit_code == 0, rm_result.output

    list_result = runner.invoke(main, ["list", *_vault_args(tmp_path)], input="pw123\n")
    assert "api-key" not in list_result.output.split("\n", 2)[-1] or "0 entries" in list_result.output


def test_rm_aborts_without_confirm(tmp_path):
    runner = CliRunner()
    runner.invoke(main, ["init", *_vault_args(tmp_path)], input="pw123\npw123\n")
    runner.invoke(main, ["add", "api-key", *_vault_args(tmp_path)], input="pw123\ndemo-fake-value-123\n")

    runner.invoke(main, ["rm", "api-key", *_vault_args(tmp_path)], input="pw123\nn\n")

    get_result = runner.invoke(main, ["get", "api-key", *_vault_args(tmp_path)], input="pw123\n")
    assert get_result.exit_code == 0
    assert "demo-fake-value-123" in get_result.output


def test_rotate_changes_password_successfully(tmp_path):
    runner = CliRunner()
    runner.invoke(main, ["init", *_vault_args(tmp_path)], input="old-pw\nold-pw\n")
    runner.invoke(main, ["add", "api-key", *_vault_args(tmp_path)], input="old-pw\ndemo-fake-value-123\n")

    rotate_result = runner.invoke(
        main, ["rotate", *_vault_args(tmp_path)], input="old-pw\nnew-pw\nnew-pw\n"
    )
    assert rotate_result.exit_code == 0, rotate_result.output

    old_get = runner.invoke(main, ["get", "api-key", *_vault_args(tmp_path)], input="old-pw\n")
    assert old_get.exit_code != 0

    new_get = runner.invoke(main, ["get", "api-key", *_vault_args(tmp_path)], input="new-pw\n")
    assert new_get.exit_code == 0
    assert "demo-fake-value-123" in new_get.output


def test_add_overwrites_existing_entry(tmp_path):
    runner = CliRunner()
    runner.invoke(main, ["init", *_vault_args(tmp_path)], input="pw123\npw123\n")
    runner.invoke(main, ["add", "api-key", *_vault_args(tmp_path)], input="pw123\nfirst-value\n")
    runner.invoke(main, ["add", "api-key", *_vault_args(tmp_path)], input="pw123\nsecond-value\n")

    result = runner.invoke(main, ["get", "api-key", *_vault_args(tmp_path)], input="pw123\n")
    assert "second-value" in result.output
    assert "first-value" not in result.output


def test_get_on_missing_vault_fails_cleanly(tmp_path):
    runner = CliRunner()
    result = runner.invoke(main, ["get", "api-key", *_vault_args(tmp_path)], input="pw123\n")

    assert result.exit_code != 0
    assert "Traceback" not in result.output
    assert "run cellar init" in result.output or "no vault at" in result.output
