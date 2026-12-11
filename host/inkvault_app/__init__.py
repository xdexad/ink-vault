"""InkVault app: the resident daemon `inkvaultd` and its local UI.

    python3 -m inkvault_app daemon [--mock] [--open]     start the daemon (owns the device)
    python3 -m inkvault_app ctl fill                     what the hotkey runs
    python3 -m inkvault_app open                         open the app window

The daemon is the only process that opens the device's serial port. The UI and the hotkey talk
to it: the UI over HTTP on 127.0.0.1 (token cookie, Host/Origin checks, no CORS), the hotkey and
the command line over a Unix socket (mode 0600) in $XDG_RUNTIME_DIR/inkvault/.
"""
__version__ = "0.14.0"
