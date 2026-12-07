#!/usr/bin/env bash
# InkVault desktop app — per-user installer for Linux (no sudo, nothing outside your home directory).
#
#   ./install.sh                  install / update into ~/.local/share/inkvault/app, then run the self-test
#   ./install.sh --enable-service also enable the systemd --user unit (start at login)
#   ./install.sh --check          only check this computer (Python, system packages) and run the self-test
#   ./install.sh --uninstall      remove the app, launcher, menu entry and unit (your settings and backups stay)
#
# Installs: the app (~/.local/share/inkvault/app), a `inkvault` launcher (~/.local/bin), a menu entry
# (~/.local/share/applications/inkvault.desktop) and a systemd --user unit (not enabled unless asked).
# System packages are never installed here: the script prints the exact apt / dnf line instead.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
DEST="$DATA/inkvault/app"                       # backups live next to it in $DATA/inkvault/backups: kept
BIN="$HOME/.local/bin"
APPS="$DATA/applications"
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
MARK=".inkvault-install"

say() { printf '%s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

check_python() {
    if ! have python3; then
        say "python3 not found. Install Python 3.10 or newer (Debian/Ubuntu: sudo apt install python3)."; return 1
    fi
    if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
        say "Python $(python3 -c 'import platform; print(platform.python_version())') is too old: InkVault needs 3.10 or newer."
        return 1
    fi
    say "Python $(python3 -c 'import platform; print(platform.python_version())'): ok"
}

distro_firefox() {   # Debian ships firefox-esr; Ubuntu / Fedora call it firefox
    if [ -r /etc/os-release ] && grep -qx 'ID=debian' /etc/os-release; then echo firefox-esr; else echo firefox; fi
}

check_packages() {
    local apt=() dnf=() notes=()
    python3 -c 'import serial' 2>/dev/null || { apt+=(python3-serial); dnf+=(python3-pyserial); notes+=("pyserial: needed to talk to the device"); }
    python3 -c 'import gi; gi.require_version("Atspi", "2.0"); from gi.repository import Atspi' 2>/dev/null \
        || { apt+=(python3-gi gir1.2-atspi-2.0 at-spi2-core); dnf+=(python3-gobject at-spi2-core); notes+=("AT-SPI: the assistant reads windows through it"); }
    if [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ] && have gdbus && ! gdbus call --session --dest org.a11y.Bus \
            --object-path /org/a11y/bus --method org.a11y.Bus.GetAddress >/dev/null 2>&1; then
        case " ${apt[*]} " in *" at-spi2-core "*) ;; *) apt+=(at-spi2-core); dnf+=(at-spi2-core) ;; esac
        notes+=("no accessibility bus in this session: install at-spi2-core (a full desktop session starts it)")
    fi
    have tesseract || { apt+=(tesseract-ocr); dnf+=(tesseract); notes+=("tesseract: reads screen text when AT-SPI cannot (optional)"); }
    have zbarimg || { apt+=(zbar-tools); dnf+=(zbar); notes+=("zbar: 2FA set-up from a QR image (optional)"); }
    python3 -c 'import cryptography' 2>/dev/null \
        || { apt+=(python3-cryptography); dnf+=(python3-cryptography); notes+=("cryptography: encrypted link to SECURE=ON firmware (optional)"); }
    if [ -n "${WAYLAND_DISPLAY:-}" ] && ! printf '%s' "${XDG_CURRENT_DESKTOP:-}" | grep -qi gnome; then
        have grim || { apt+=(grim); dnf+=(grim); notes+=("grim: screenshots on wlroots desktops (optional)"); }
    fi
    have notify-send || { apt+=(libnotify-bin); dnf+=(libnotify); notes+=("notify-send: result notifications (optional)"); }
    if ! have chromium && ! have chromium-browser && ! have google-chrome && ! have firefox && ! have firefox-esr; then
        apt+=("$(distro_firefox)"); dnf+=(firefox); notes+=("a browser for the app window (Chromium or Firefox)")
    fi
    if [ ${#apt[@]} -eq 0 ]; then
        say "System packages: ok"
        return 0
    fi
    say "Missing system packages:"
    for n in "${notes[@]}"; do say "  - $n"; done
    say "Install them with one of:"
    say "  sudo apt install ${apt[*]}"
    say "  sudo dnf install ${dnf[*]}"
    say "(the app starts without the optional ones; the device needs pyserial)"
}

check_serial_access() {   # the device's link is a USB serial port (ttyACM*), group dialout on Debian/Ubuntu/Fedora
    if getent group dialout >/dev/null 2>&1 && ! id -nG | tr ' ' '\n' | grep -qx dialout; then
        say "Note: your user is not in the 'dialout' group, so the app cannot open the device's serial port."
        say "  sudo usermod -aG dialout \$USER     (then log out and in again)"
    fi
}

selftest() {
    say "Self-test (mock device, no hardware):"
    PYTHONPATH="$1/host" python3 -m inkvault_app selftest
}

hotkey_hints() {
    local exe="$BIN/inkvault"
    say ""
    say "Hotkeys (optional, set them yourself): open the app = $exe, fill the focused window = $exe fill"
    case "${XDG_CURRENT_DESKTOP:-}" in
        *GNOME*|*gnome*)
            say "GNOME: Settings → Keyboard → View and Customise Shortcuts → Custom Shortcuts → add two:"
            say "  InkVault open → $exe          (e.g. Ctrl+Shift+P)"
            say "  InkVault fill → $exe fill     (e.g. Ctrl+Alt+P)" ;;
        *KDE*|*kde*)
            say "KDE Plasma: System Settings → Shortcuts → Add Command: '$exe' and '$exe fill'." ;;
        *labwc*|*wlroots*|*sway*|*Hyprland*)
            say "labwc (~/.config/labwc/rc.xml, inside <keyboard>), then labwc --reconfigure:"
            say "  <keybind key=\"C-S-p\"><action name=\"Execute\" command=\"$exe\" /></keybind>"
            say "  <keybind key=\"C-A-p\"><action name=\"Execute\" command=\"$exe fill\" /></keybind>"
            say "sway: bindsym Ctrl+Shift+p exec $exe / bindsym Ctrl+Alt+p exec $exe fill" ;;
        *)
            say "Bind '$exe' and '$exe fill' to keys in your desktop's keyboard settings." ;;
    esac
}

install_app() {
    check_python
    check_packages
    check_serial_access
    if [ ! -d "$HERE/host/inkvault_app" ]; then
        say "Run this script from the unpacked inkvault-host-<version> directory."; exit 1
    fi
    if [ -d "$DEST" ] && [ ! -f "$DEST/$MARK" ]; then
        say "$DEST exists but was not made by this installer: not touching it."; exit 1
    fi
    local tmp="$DEST.new.$$"
    rm -rf "$tmp"
    mkdir -p "$tmp"
    cp -R "$HERE/host" "$HERE/demo" "$tmp/"
    cp "$HERE/VERSION" "$tmp/" 2>/dev/null || true
    touch "$tmp/$MARK"
    rm -rf "$DEST"
    mkdir -p "$(dirname "$DEST")"
    mv "$tmp" "$DEST"
    chmod -R go-w "$DEST"
    say "App: $DEST"

    mkdir -p "$BIN"
    cat > "$BIN/inkvault" <<EOF
#!/bin/sh
# InkVault launcher (made by install.sh). No arguments: open the app (starts inkvaultd if needed).
#   inkvault fill | daemon [--mock] | status | selftest | demo | ctl <cmd>
APP="$DEST"
export PYTHONPATH="\$APP/host\${PYTHONPATH:+:\$PYTHONPATH}"
cd "\$APP/host" || exit 1
[ \$# -eq 0 ] && set -- open
[ "\$1" = demo ] && { shift; exec python3 "\$APP/demo/server.py" "\$@"; }
exec python3 -m inkvault_app "\$@"
EOF
    chmod 755 "$BIN/inkvault"
    say "Launcher: $BIN/inkvault"
    LAUNCH=inkvault
    case ":$PATH:" in *":$BIN:"*) ;; *)
        LAUNCH="$BIN/inkvault"
        say "  $BIN is not in your PATH yet: use the full path below, or log out and in again"
        say "  (on Debian/Ubuntu ~/.profile adds ~/.local/bin once it exists)" ;;
    esac

    mkdir -p "$APPS"
    cat > "$APPS/inkvault.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=InkVault
Comment=Hardware password vault: device, entries, fill history
Exec=$BIN/inkvault
Icon=$DEST/host/inkvault_app/web/mark.svg
Terminal=false
Categories=Utility;Security;
EOF
    chmod 644 "$APPS/inkvault.desktop"
    say "Menu entry: $APPS/inkvault.desktop"

    mkdir -p "$UNIT_DIR"
    cat > "$UNIT_DIR/inkvaultd.service" <<EOF
[Unit]
Description=InkVault daemon (device link, hotkey, local app UI)
# the app window needs the desktop: start after it (the daemon finds WAYLAND_DISPLAY / DISPLAY itself)
After=graphical-session.target

[Service]
Type=simple
Environment=PYTHONPATH=$DEST/host
Environment=PYTHONUNBUFFERED=1
WorkingDirectory=$DEST/host
ExecStart=$(command -v python3) -m inkvault_app daemon
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
UMask=0077

[Install]
WantedBy=default.target
EOF
    say "systemd --user unit: $UNIT_DIR/inkvaultd.service"
    if have systemctl && systemctl --user show-environment >/dev/null 2>&1; then
        systemctl --user daemon-reload || true
        if [ "${ENABLE_SERVICE:-0}" = 1 ]; then
            systemctl --user enable --now inkvaultd && say "  enabled and started (starts at login)"
        else
            say "  not enabled: start at login with  systemctl --user enable --now inkvaultd"
        fi
    elif [ "${ENABLE_SERVICE:-0}" = 1 ]; then
        say "  WARNING: no systemd user manager in this session (e.g. over ssh), so start at login was NOT enabled."
        say "  From your desktop session run:  systemctl --user enable --now inkvaultd"
    else
        say "  (no systemd user manager in this session; from the desktop: systemctl --user enable --now inkvaultd)"
    fi
    say ""
    selftest "$DEST"
    hotkey_hints
    say ""
    say "Done. Open the app: $LAUNCH   (or InkVault in the app menu)"
    say "Without a device: $LAUNCH daemon --mock --open   (keep it running; closing it ends the mock session)"
}

uninstall_app() {
    if have systemctl && [ -f "$UNIT_DIR/inkvaultd.service" ]; then
        systemctl --user disable --now inkvaultd 2>/dev/null || true
    fi
    rm -f "$UNIT_DIR/inkvaultd.service"
    have systemctl && systemctl --user daemon-reload 2>/dev/null || true
    rm -f "$APPS/inkvault.desktop"
    if [ -f "$BIN/inkvault" ] && grep -q "made by install.sh" "$BIN/inkvault"; then rm -f "$BIN/inkvault"; fi
    if [ -f "$DEST/$MARK" ]; then rm -rf "$DEST"; fi
    rmdir "$(dirname "$DEST")" 2>/dev/null || true          # only if empty: backups stay
    say "InkVault removed. Kept: your settings (~/.config/inkvault) and backups ($DATA/inkvault/backups), if any."
}

case "${1:-}" in
    ""|--install) install_app ;;
    --enable-service) ENABLE_SERVICE=1 install_app ;;
    --check) check_python; check_packages; check_serial_access; selftest "$HERE" ;;
    --uninstall) uninstall_app ;;
    -h|--help) sed -n '2,12p' "$0" ;;
    *) say "unknown option $1 (see --help)"; exit 2 ;;
esac
