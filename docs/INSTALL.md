# Installing the InkVault desktop app

The desktop app is the computer side of InkVault: a small daemon (`inkvaultd`) that owns the link to the
device, a local web UI (device, entries, fill history, backup, settings) and the assistant that reads the focused
window and asks the device to type. Everything runs on your computer; nothing goes to a network service.

## Requirements

- Linux with a desktop session (tested: Raspberry Pi OS with labwc on a uConsole, Ubuntu with GNOME).
- Python 3.10 or newer.
- System packages (Debian / Ubuntu names; `install.sh` prints the Fedora ones too):
  - `python3-serial` — the device link;
  - `python3-gi`, `gir1.2-atspi-2.0`, `at-spi2-core` — the assistant reads windows through AT-SPI (a full
    desktop session starts the accessibility bus);
  - optional: `python3-cryptography` (the encrypted link; firmware has it unless built with `SECURE=OFF`), `tesseract-ocr` (screen text),
    `zbar-tools` (2FA set-up from a QR image), `grim` (screenshots on wlroots desktops such as labwc / sway),
    `libnotify-bin` (notifications);
  - a browser for the app window: Chromium, or Firefox (`firefox` on Ubuntu, `firefox-esr` on Debian).
- The device's serial port must be accessible to your user: Debian / Ubuntu / Fedora group `dialout`
  (`sudo usermod -aG dialout $USER`, then log out and in).

`install.sh` checks all of this and prints the exact `apt` / `dnf` line for what is missing. It never runs `sudo`.

## Install

```bash
tar xzf inkvault-host-<version>.tar.gz
cd inkvault-host-<version>
./install.sh
```

This puts the app into `~/.local/share/inkvault/app`, adds a `inkvault` launcher in `~/.local/bin`, a
**InkVault** entry in the application menu and a systemd user unit (not enabled), then runs a self-test with a
mock device. If `~/.local/bin` was not in your `PATH` before, the installer prints the full path to use
(`~/.local/bin/inkvault`) until you log out and in again. To start the daemon at login as well (from your desktop
session — over ssh there is no user manager, and the installer says so):

```bash
./install.sh --enable-service
```

Optional hotkeys: the installer prints the steps for your desktop. Suggested: **Ctrl+Shift+P** opens the app
(`inkvault`), **Ctrl+Alt+P** fills the focused window (`inkvault fill`).

## First run

1. Plug in the InkVault device and unlock it on the device.
2. Open the app: `inkvault`, or **InkVault** in the menu. The first InkVault the app sees becomes *its*
   device; another one is refused until you choose "Use this device instead".
3. Follow the **Setup guide** in the app: pair and compare the code on both screens (once per computer: after
   that the app reopens the encrypted link by itself after every unlock; the key is in
   `~/.config/inkvault/pairs.json`, readable only by you). With firmware built `SECURE=OFF` choose
   **Skip (unencrypted link)**. Optionally load the synthetic
   demo entries, then try a fill.

No device yet? Try everything with the mock device and the synthetic demo vault:

```bash
inkvault daemon --mock --open   # mock device + app window; keep this terminal open (Ctrl+C ends it)
inkvault demo                   # in a second terminal: demo sign-in pages on http://<site>.localhost:8800
```

While the mock daemon runs, `inkvault` (or the menu entry) opens its window. If no daemon is running,
`inkvault` starts the normal one for a real device and says so in a notification — the mock vault is only there
while `daemon --mock` runs.

Quick check of an installation without hardware: `inkvault selftest` (or `./install.sh --check`).

## Optional: local model

The assistant works with rules alone. A small local model (llama.cpp + Qwen3, CPU only, offline at run time)
helps with unusual forms. Set it up with the script in `~/.local/share/inkvault/app/host/tools/`, then choose it in
**Settings → Local model**:

```bash
ai_setup.sh models        # download the models (about 2.3 GB), check their sha256
ai_setup.sh llama-src     # fetch the pinned llama.cpp source
ai_setup.sh llama-build   # build llama-server (needs cmake and a C++ compiler)
ai_setup.sh check         # show what is installed
```

Everything goes to `~/inkvault-ai` (`INKVAULT_AI_DIR`). Licences: [THIRD_PARTY.md](../THIRD_PARTY.md).

## Uninstall

```bash
./install.sh --uninstall
```

Removes the app, the launcher, the menu entry and the systemd unit. Your settings (`~/.config/inkvault`) and
encrypted backups (`~/.local/share/inkvault/backups`) are kept; delete them yourself if you want.

## Security notes

- The local API listens on 127.0.0.1 only, needs a per-start token and checks `Origin` / `Host`; web pages cannot
  call it. The app never shows, stores or logs a stored password, a 2FA seed, a PIN or the backup words; a new 2FA secret or password you type into it during setup only passes through to the device.
- Every secret is typed by the device itself after you confirm on its screen. See [SECURITY.md](SECURITY.md).
