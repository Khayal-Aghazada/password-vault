# Password Vault

A local, encrypted password manager with a modern desktop GUI (Python + CustomTkinter), in dark and light themes.

Keyboard shortcuts: **Ctrl+N** new entry · **Ctrl+S** save · **Ctrl+F** search · **Ctrl+L** lock.

## Run

```powershell
py -m pip install -r requirements.txt
py app.py
```

Or double-click `run.bat`.

The first launch asks you to create a **master password**. Every launch after that asks for it before anything is shown.

## Features

- Master password needed on every launch. After 3 wrong tries, each new attempt makes you wait longer (up to 30 s).
- Search across name, username and URL
- Entry list plus a detail panel. The password field is hidden until you tick **Show**.
- **Copy** buttons. The clipboard clears itself after 20 s.
- **Auto-lock** after 5 minutes without activity, and a **Lock** button
- **Generator:** random passwords (length 8–64, choice of character types, option to skip look-alike characters) or passphrases (`maple-otter-canyon-...`). Shows estimated entropy.
- Strength meter, and you can change the master password

## How it's protected

| Part | What it uses |
|---|---|
| Key from master password | **Argon2id** (64 MiB memory, 3 passes, random 16-byte salt) |
| Encryption | **AES-256-GCM**, with a new random nonce on every save |
| Tamper detection | The GCM tag covers both the data and the file header |
| Writes | Atomic (temp file, then rename), so a crash can't corrupt the vault |

The master password is **never stored**. A wrong password simply fails to decrypt.
If you forget it, the data **cannot be recovered**.

Everything is saved in `vault.enc` next to `app.py`. Back that file up (it's encrypted).

## Limits to know about

- Windows **clipboard history** (Win+V) may keep copies of anything you copy. Turn it off in Settings → System → Clipboard if that worries you.
- Python can't reliably wipe secrets from memory, so malware already running on your PC could read them. The same is true for most password managers.
- This is a learning project and hasn't been security-audited.

## Files

- `app.py`: the GUI
- `vault.py`: encrypted storage
- `generator.py`: password and passphrase generator, strength estimate
