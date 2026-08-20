# cellar

[![CI](https://github.com/ReazGan/cellar/actions/workflows/ci.yml/badge.svg)](https://github.com/ReazGan/cellar/actions/workflows/ci.yml)

Local encrypted secrets/notes vault. One file on disk, one master password.
No server, no sync, no accounts.

![cellar listing two demo entries](docs/screenshot.svg)

## Install

```
git clone https://github.com/ReazGan/cellar
cd cellar
pip install -e .
```

## Usage

```
$ cellar init
Master password: 
Confirm master password: 
vault created at /Users/you/.cellar/vault

$ cellar add github-token
Master password: 
Value: 
saved github-token

$ cellar get github-token
Master password: 
demo-fake-value-123

$ cellar list
Master password: 
                        cellar — ~/.cellar/vault
┏━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ name         ┃ created                   ┃ updated                   ┃
┡━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ github-token │ 2026-08-20T12:00:00+00:00 │ 2026-08-20T12:00:00+00:00 │
└──────────────┴───────────────────────────┴───────────────────────────┘

1 entries
```

`list` never prints values, only names and timestamps.

## Commands

- `cellar init [--vault-path PATH] [--force]` — create a new vault. Refuses to
  overwrite an existing one unless `--force` is given.
- `cellar add <name>` — add or overwrite an entry. Prompts for the master
  password and the value, both hidden.
- `cellar get <name> [--clip]` — print a value to stdout. `--clip` copies it
  to the clipboard instead (via `pyperclip`, if available — falls back to
  stdout in headless environments).
- `cellar list` — table of entry names + created/updated timestamps. Never
  shows values.
- `cellar rm <name>` — remove an entry, asks for confirmation first.
- `cellar rotate` — change the master password. Decrypts with the old one,
  re-encrypts every entry with the new one.

All commands accept `--vault-path` to point at a vault file other than the
default `~/.cellar/vault`.

## How it works

The vault is a single JSON file: a KDF salt + parameters, and a ciphertext
blob. The salt is not secret and doesn't need to be — it just needs to be
unique per vault so the same password produces a different key for two
different vaults.

**Key derivation** — the master password goes through `scrypt`
(`cryptography.hazmat.primitives.kdf.scrypt.Scrypt`), not a fast hash and not
even PBKDF2. Scrypt is memory-hard: cracking it costs real RAM per password
guess, not just CPU time, which is what makes cheap parallel hardware (GPUs,
ASICs) far less effective against it than against a CPU-bound KDF. For a
vault where the realistic attack is "someone has the file and is trying
passwords offline," that's the property that matters.

**Encryption** — the derived key encrypts the entries as one `Fernet` token
(`cryptography.fernet.Fernet`, AES-128-CBC + HMAC-SHA256). Fernet verifies
the HMAC before ever returning plaintext, so a wrong password or a tampered
file raises `InvalidToken` — cellar catches that and prints a plain error
instead of a stack trace or, worse, garbage plaintext. That's authenticated
encryption for free, without hand-rolling a MAC-then-encrypt scheme.

**Writes** are atomic: cellar writes to a temp file in the same directory,
fsyncs it, then renames it over the real vault file. A crash mid-write can't
leave a half-written, corrupted vault behind.

## No recovery

There is no password reset. The master password is the only thing that can
derive the key that decrypts the vault. If you lose it, the data in the vault
is gone — that's not a bug, it's the same tradeoff every vault of this kind
makes for not putting a backdoor in the encryption.

## License

MIT
