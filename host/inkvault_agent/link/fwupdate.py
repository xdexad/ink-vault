"""Firmware update over USB with the InkVault bootloader (firmware/UPDATE_FORMAT.md).

The update file (.ivfw) is a signed manifest followed by the application image. The device's bootloader
checks the signature before it erases anything and every 8 KB page against its hash before writing it;
a file that is not signed with a key the bootloader trusts changes nothing.

    python3 -m inkvault_agent.link update FILE.ivfw

asks the running firmware for update mode (the owner holds B4 on the device; then the vault locks and
the device restarts into its bootloader), waits for the USB serial port "InkVault update" and sends the
file. With B1 and B4 held while the device powers up, the bootloader starts in update mode by itself
(no firmware needed: recovery). The vault in flash bank 2 is never touched.
"""
import hashlib
import struct
import time

MAN_SIZE = 2048
MAN_SIGNED = 1984
MAN_MAGIC = 0x57465649
APP_MAX = 0x08080000 - 0x0800A000
PAGE = 8192
CHUNK = 1024
VID, PID = 0x1209, 0x0001
PRODUCT = "InkVault update"


class UpdateError(Exception):
    pass


def parse(blob):
    """Manifest fields of an update file; raises UpdateError on a file that cannot be right."""
    if len(blob) <= MAN_SIZE:
        raise UpdateError("not an InkVault firmware file (too short)")
    f = struct.unpack_from("<IHHIIIIII", blob, 0)
    if f[0] != MAN_MAGIC or f[1] != 1 or f[2] != MAN_SIZE:
        raise UpdateError("not an InkVault firmware file")
    m = {"version": f[3], "image_size": f[5], "flags": f[7], "built": f[8],
         "version_str": blob[32:48].rstrip(b"\0").decode("ascii", "replace"),
         "key_id": blob[48:56].hex(), "git": blob[56:64].rstrip(b"\0").decode("ascii", "replace"),
         "dev": bool(f[7] & 1)}
    if f[7] & 2:
        raise UpdateError("a bootloader file (.ivbl): install it with boot-update, not update")
    image = blob[MAN_SIZE:]
    if m["image_size"] != len(image) or len(image) > APP_MAX:
        raise UpdateError("damaged file: image of %d bytes, manifest says %d" % (len(image), m["image_size"]))
    if hashlib.sha256(image).digest() != blob[64:96]:
        raise UpdateError("damaged file: image hash differs")
    for i in range(0, len(image), PAGE):
        if hashlib.sha256(image[i:i + PAGE]).digest() != blob[96 + 32 * (i // PAGE):128 + 32 * (i // PAGE)]:
            raise UpdateError("damaged file: page %d hash differs" % (i // PAGE))
    return m


def _packed(text):
    """"1.3.0" -> the manifest's version number; 0 for "none" or anything else."""
    try:
        a, b, c = (int(x) for x in text.split("."))
    except ValueError:
        return 0
    return a << 24 | b << 16 | c << 8


def find_port():
    """Device path of the bootloader's serial port, or None."""
    from serial.tools import list_ports
    for p in list_ports.comports():
        if p.vid == VID and p.pid == PID and PRODUCT in ((p.product or "") + " " + (p.interface or "")):
            return p.device
    return None


def wait_port(timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        p = find_port()
        if p:
            return p
        time.sleep(0.25)
    return None


class Bootloader:
    """The bootloader's line protocol (firmware/bootloader/boot_update.c)."""

    def __init__(self, port, timeout=10.0):
        import serial
        self.s = None
        end = time.time() + 5.0
        while True:                       # the port node may still belong to root for a moment (udev)
            try:
                self.s = serial.Serial(port, 115200, timeout=timeout)
                break
            except serial.SerialException:
                if time.time() > end:
                    raise
                time.sleep(0.2)
        self.s.reset_input_buffer()

    def close(self):
        if self.s:
            self.s.close()
            self.s = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _line(self):
        ln = self.s.readline().decode("ascii", "replace").strip()
        if not ln:
            raise UpdateError("the bootloader does not answer")
        return ln

    def cmd(self, text):
        self.s.write(text.encode() + b"\n")
        self.s.flush()
        return self._line()

    def info(self):
        ln = self.cmd("INFO")
        if not ln.startswith("IVBOOT "):
            raise UpdateError("unexpected answer %r" % ln)
        parts = ln.split()
        d = {"version": int(parts[1]), "kind": parts[2]}
        for p in parts[3:]:
            k, _, v = p.partition("=")
            d[k] = v
        d["keys"] = [k for k in d.get("keys", "").split(",") if k]
        d["valid"] = d.get("valid") == "1"
        return d

    def write(self, blob, progress=None):
        ln = self.cmd("WRITE %d" % len(blob))
        if ln != "OK":
            raise UpdateError("refused: %s" % ln)
        sent = 0
        while sent < len(blob):
            piece = blob[sent:sent + CHUNK]
            self.s.write(piece)
            self.s.flush()
            sent += len(piece)
            ln = self._line()
            if ln.startswith("ERR"):
                raise UpdateError("the device refused the file: %s" % ln[4:])
            if progress:
                progress(sent, len(blob))
            if ln.startswith("DONE"):
                return ln.split(None, 1)[1] if " " in ln else ""
            if not ln.startswith("OK"):
                raise UpdateError("unexpected answer %r" % ln)
        raise UpdateError("the device did not confirm the end of the file")

    def boot(self):
        return self.cmd("BOOT")


def update(blob, open_device=None, on_pending=None, progress=None, out=print, wait_app=True):
    """Install an update file. open_device(): a link Device of the running firmware, used to ask for update
    mode when the bootloader is not there yet. Returns the installed version."""
    m = parse(blob)
    out("firmware %s (git %s), %d bytes, key %s%s" % (m["version_str"], m["git"] or "-", m["image_size"],
                                                     m["key_id"], ", development build" if m["dev"] else ""))
    port = find_port()
    if not port:
        if open_device is None:
            raise UpdateError("no device in update mode (hold B1 and B4 while plugging it in)")
        from . import LinkError
        dev = open_device()
        try:
            out("asking the device for update mode: hold B4 on the device")
            dev.enter_update(on_pending=on_pending)
        except LinkError:
            raise UpdateError("update mode refused on the device")
        finally:
            try:
                dev.close()
            except Exception:
                pass
        port = wait_port(30.0)
        if not port:
            raise UpdateError("the bootloader did not appear (USB serial port \"%s\")" % PRODUCT)
    return send(port, blob, m, progress=progress, out=out, wait_app=wait_app)


def send(port, blob, m, progress=None, out=print, wait_app=True):
    """Write a parsed update file (m = parse(blob)) to the bootloader on `port`; returns the installed version.
    Refuses before sending when the bootloader does not trust the key or takes no development build."""
    with Bootloader(port) as bl:
        info = bl.info()
        out("bootloader %d (%s), installed %s%s" % (info["version"], info["kind"], info.get("installed", "?"),
                                                    "" if info["valid"] else " (no valid firmware)"))
        if m["key_id"] not in info["keys"]:
            raise UpdateError("this device does not trust key %s (it trusts %s)" % (m["key_id"], ", ".join(info["keys"])))
        if m["dev"] and info["kind"] == "release":
            raise UpdateError("a release bootloader takes no development build")
        if info["kind"] == "release":
            for what in ("installed", "floor"):
                v = _packed(info.get(what, ""))
                if v and m["version"] < v and (what == "floor" or info["valid"]):
                    raise UpdateError("the device takes no version older than %s (%s)" % (info[what], what))
        version = bl.write(blob, progress=progress)
    out("installed %s; the device restarts" % version)
    if wait_app:
        end = time.time() + 20.0
        while time.time() < end and find_port():
            time.sleep(0.25)
    return version
