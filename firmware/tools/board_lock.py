"""Python side of board_lock.sh: tools that touch the shared board call require()."""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def require(resource="board"):
    """Exit unless IV_LOCK_OWNER holds the lock. On the test host (commands started by
    pi.sh, which already checked the lock on the main computer) IV_LOCK_CHECKED=1 skips it."""
    if os.environ.get("IV_LOCK_CHECKED") == "1":
        return
    env = dict(os.environ, RES=resource)
    r = subprocess.run([os.path.join(HERE, "board_lock.sh"), "check", os.environ.get("IV_LOCK_OWNER", "")], env=env)
    if r.returncode != 0:
        sys.exit(1)


def console_port():
    """The ST-LINK virtual COM port (the UART console). /dev/ttyACM0 is not safe: with the board's own USB on the
    same computer, ttyACM0 can be the device's link port. IV_CONSOLE_PORT overrides."""
    import glob
    env = os.environ.get("IV_CONSOLE_PORT")
    if env:
        return env
    found = sorted(glob.glob("/dev/serial/by-id/*STLINK*-if0[0-9]") + glob.glob("/dev/serial/by-id/*STLink*-if0[0-9]"))
    return found[0] if found else "/dev/ttyACM0"
