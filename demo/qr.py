"""QR code as inline SVG for the demo pages, through the system's libqrencode (ctypes, LGPL-2.1, no
Python dependency). Returns None where the library is not installed (the page then says so)."""
import ctypes
import ctypes.util
import html


class _QRcode(ctypes.Structure):
    _fields_ = [("version", ctypes.c_int), ("width", ctypes.c_int), ("data", ctypes.POINTER(ctypes.c_ubyte))]


_lib = None


def _load():
    global _lib
    if _lib is None:
        name = ctypes.util.find_library("qrencode") or "libqrencode.so.4"
        try:
            lib = ctypes.CDLL(name)
        except OSError:
            _lib = False
            return None
        lib.QRcode_encodeString.restype = ctypes.POINTER(_QRcode)
        lib.QRcode_encodeString.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int]
        lib.QRcode_free.argtypes = [ctypes.POINTER(_QRcode)]
        _lib = lib
    return _lib or None


def available():
    return _load() is not None


def matrix(text):
    """-> list of rows of 0/1, or None without libqrencode."""
    lib = _load()
    if lib is None:
        return None
    QR_ECLEVEL_M, QR_MODE_8 = 1, 2
    p = lib.QRcode_encodeString(text.encode("utf-8"), 0, QR_ECLEVEL_M, QR_MODE_8, 1)
    if not p:
        return None
    try:
        w = p.contents.width
        d = p.contents.data
        return [[d[y * w + x] & 1 for x in range(w)] for y in range(w)]
    finally:
        lib.QRcode_free(p)


def svg(text, module=6, quiet=4, label="QR code"):
    m = matrix(text)
    if m is None:
        return None
    n = len(m) + 2 * quiet
    rects = "".join('<rect x="%d" y="%d" width="1" height="1"/>' % (x + quiet, y + quiet)
                    for y, row in enumerate(m) for x, v in enumerate(row) if v)
    return ('<svg role="img" aria-label="%s" xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" '
            'viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="%d" height="%d" fill="#fff"/>'
            '<g fill="#000">%s</g></svg>' % (html.escape(label), n * module, n * module, n, n, n, n, rects))
