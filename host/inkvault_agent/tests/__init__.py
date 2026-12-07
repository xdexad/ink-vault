import os

# The pre-fill layout check (keyboard.py) reads the desktop's active layout. Unit tests must not depend on
# the layout the developer has switched to: tests that exercise the check patch keyboard.active_layout.
os.environ.setdefault("INKVAULT_KEYBOARD_LAYOUT", "us")
