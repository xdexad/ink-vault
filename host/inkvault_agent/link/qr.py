"""QR codes for the desktop app (byte mode), with no extra dependency.

A Python port of the QR Code generator library by Project Nayuki (MIT License; copyright (c) Project Nayuki;
the license text is in firmware/inkvault_cmake/app/third_party/qrcodegen/LICENSE.txt, the C original the
firmware uses). Same algorithm: smallest version for the data, error correction raised while it still fits,
the mask with the lowest penalty. tests/test_qr.py compares its output with the C library's, module by module.

    m = encode(b"otpauth://totp/...")       # list of rows, True = dark
    svg = to_svg(m)
"""

ECC_LOW, ECC_MEDIUM, ECC_QUARTILE, ECC_HIGH = 0, 1, 2, 3

ECC_CODEWORDS_PER_BLOCK = (
    (-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30,
     30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    (-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28,
     28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28),
    (-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30,
     30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    (-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30,
     30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
)
NUM_ERROR_CORRECTION_BLOCKS = (
    (-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18,
     19, 19, 20, 21, 22, 24, 25),
    (-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31,
     33, 35, 37, 38, 40, 43, 45, 47, 49),
    (-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40,
     43, 45, 48, 51, 53, 56, 59, 62, 65, 68),
    (-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48,
     51, 54, 57, 60, 63, 66, 70, 74, 77, 81),
)
PENALTY_N1, PENALTY_N2, PENALTY_N3, PENALTY_N4 = 3, 3, 40, 10


def _raw_modules(ver):
    result = (16 * ver + 128) * ver + 64
    if ver >= 2:
        n = ver // 7 + 2
        result -= (25 * n - 10) * n - 55
        if ver >= 7:
            result -= 36
    return result


def _data_codewords(ver, ecl):
    return _raw_modules(ver) // 8 - ECC_CODEWORDS_PER_BLOCK[ecl][ver] * NUM_ERROR_CORRECTION_BLOCKS[ecl][ver]


def _rs_mul(x, y):
    z = 0
    for i in range(7, -1, -1):
        z = ((z << 1) ^ ((z >> 7) * 0x11D)) & 0xFF
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree):
    result = [0] * degree
    result[-1] = 1
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _rs_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _rs_mul(root, 0x02)
    return result


def _rs_remainder(data, divisor):
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for j, coef in enumerate(divisor):
            result[j] ^= _rs_mul(coef, factor)
    return result


def _align_positions(ver):
    if ver == 1:
        return []
    n = ver // 7 + 2
    step = 26 if ver == 32 else (ver * 4 + n * 2 + 1) // (n * 2 - 2) * 2
    pos = [ver * 4 + 10 - i * step for i in range(n - 1)]
    return [6] + pos[::-1]


class _Grid:
    def __init__(self, ver):
        self.ver, self.size = ver, ver * 4 + 17
        self.mod = [[False] * self.size for _ in range(self.size)]
        self.fn = [[False] * self.size for _ in range(self.size)]

    def set_fn(self, x, y, dark):
        self.mod[y][x] = dark
        self.fn[y][x] = True

    def function_patterns(self):
        s = self.size
        for i in range(s):
            self.set_fn(6, i, i % 2 == 0)
            self.set_fn(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (s - 4, 3), (3, s - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < s and 0 <= y < s:
                        self.set_fn(x, y, max(abs(dx), abs(dy)) not in (2, 4))
        al = _align_positions(self.ver)
        n = len(al)
        for i in range(n):
            for j in range(n):
                if (i == 0 and j == 0) or (i == 0 and j == n - 1) or (i == n - 1 and j == 0):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set_fn(al[i] + dx, al[j] + dy, max(abs(dx), abs(dy)) != 1)
        self.format_bits(ECC_LOW, 0)               # reserves the modules; drawn for real after masking
        if self.ver >= 7:
            rem = self.ver
            for _ in range(12):
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
            bits = self.ver << 12 | rem
            for i in range(18):
                b = (bits >> i) & 1 != 0
                a, c = s - 11 + i % 3, i // 3
                self.set_fn(a, c, b)
                self.set_fn(c, a, b)

    def format_bits(self, ecl, mask):
        data = (1, 0, 3, 2)[ecl] << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        bit = lambda i: (bits >> i) & 1 != 0  # noqa: E731
        s = self.size
        for i in range(6):
            self.set_fn(8, i, bit(i))
        self.set_fn(8, 7, bit(6))
        self.set_fn(8, 8, bit(7))
        self.set_fn(7, 8, bit(8))
        for i in range(9, 15):
            self.set_fn(14 - i, 8, bit(i))
        for i in range(8):
            self.set_fn(s - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.set_fn(8, s - 15 + i, bit(i))
        self.set_fn(8, s - 8, True)

    def codewords(self, data):
        s, i, nbits = self.size, 0, len(data) * 8
        right = s - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(s):
                for j in range(2):
                    x = right - j
                    y = s - 1 - vert if ((right + 1) & 2) == 0 else vert
                    if not self.fn[y][x] and i < nbits:
                        self.mod[y][x] = (data[i >> 3] >> (7 - (i & 7))) & 1 != 0
                        i += 1
            right -= 2

    def mask(self, m):
        f = (lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
             lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
             lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
             lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0)[m]
        for y in range(self.size):
            for x in range(self.size):
                if not self.fn[y][x] and f(x, y):
                    self.mod[y][x] = not self.mod[y][x]

    def penalty(self):
        s, mod, result = self.size, self.mod, 0

        def add_history(run, hist):
            if hist[0] == 0:
                run += s
            hist.insert(0, run)
            hist.pop()

        def count(hist):
            n = hist[1]
            core = n > 0 and hist[2] == n and hist[3] == n * 3 and hist[4] == n and hist[5] == n
            return (1 if core and hist[0] >= n * 4 and hist[6] >= n else 0) + \
                   (1 if core and hist[6] >= n * 4 and hist[0] >= n else 0)

        def line_score(cells):
            r, color, run, hist = 0, False, 0, [0] * 7
            for c in cells:
                if c == color:
                    run += 1
                    if run == 5:
                        r += PENALTY_N1
                    elif run > 5:
                        r += 1
                else:
                    add_history(run, hist)
                    if not color:
                        r += count(hist) * PENALTY_N3
                    color, run = c, 1
            if color:
                add_history(run, hist)
                run = 0
            add_history(run + s, hist)
            return r + count(hist) * PENALTY_N3

        for y in range(s):
            result += line_score(mod[y])
        for x in range(s):
            result += line_score([mod[y][x] for y in range(s)])
        for y in range(s - 1):
            for x in range(s - 1):
                c = mod[y][x]
                if c == mod[y][x + 1] == mod[y + 1][x] == mod[y + 1][x + 1]:
                    result += PENALTY_N2
        dark = sum(sum(1 for c in row if c) for row in mod)
        total = s * s
        k = (abs(dark * 20 - total * 10) + total - 1) // total - 1
        return result + k * PENALTY_N4


def encode(data, ecl=ECC_MEDIUM, boost_ecl=True, mask=None):
    """QR code of `data` (bytes or str, byte mode) -> list of rows of bools (True = dark), no quiet zone."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    data = bytes(data)
    for ver in range(1, 41):
        cc = 8 if ver <= 9 else 16
        used = 4 + cc + 8 * len(data)
        if len(data) < (1 << cc) and used <= _data_codewords(ver, ecl) * 8:
            break
    else:
        raise ValueError("data too long for a QR code")
    for e in (ECC_MEDIUM, ECC_QUARTILE, ECC_HIGH):
        if boost_ecl and used <= _data_codewords(ver, e) * 8:
            ecl = e
    bits = []

    def put(val, n):
        bits.extend((val >> i) & 1 for i in range(n - 1, -1, -1))
    put(0x4, 4)
    put(len(data), cc)
    for b in data:
        put(b, 8)
    cap = _data_codewords(ver, ecl) * 8
    put(0, min(4, cap - len(bits)))
    put(0, (8 - len(bits) % 8) % 8)
    pad = 0xEC
    while len(bits) < cap:
        put(pad, 8)
        pad ^= 0xEC ^ 0x11
    dat = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]

    nblocks = NUM_ERROR_CORRECTION_BLOCKS[ecl][ver]
    ecclen = ECC_CODEWORDS_PER_BLOCK[ecl][ver]
    raw = _raw_modules(ver) // 8
    nshort = nblocks - raw % nblocks
    shortlen = raw // nblocks
    div = _rs_divisor(ecclen)
    blocks, k = [], 0
    for i in range(nblocks):
        n = shortlen - ecclen + (0 if i < nshort else 1)
        d = dat[k:k + n]
        k += n
        ecc = _rs_remainder(d, div)
        if i < nshort:
            d.append(None)
        blocks.append(d + ecc)
    out = []
    for i in range(len(blocks[0])):
        for j, b in enumerate(blocks):
            if i != shortlen - ecclen or j >= nshort:
                out.append(b[i])

    g = _Grid(ver)
    g.function_patterns()
    g.codewords(out)
    if mask is None:
        best = None
        for m in range(8):
            g.mask(m)
            g.format_bits(ecl, m)
            p = g.penalty()
            if best is None or p < best[0]:
                best = (p, m)
            g.mask(m)
        mask = best[1]
    g.mask(mask)
    g.format_bits(ecl, mask)
    return g.mod


def to_svg(modules, scale=6, border=4, title=""):
    """An SVG drawing of the modules (dark on white, a quiet zone of `border` modules)."""
    from xml.sax.saxutils import escape
    n = len(modules) + 2 * border
    path = "".join("M%d,%dh1v1h-1z" % (x + border, y + border)
                   for y, row in enumerate(modules) for x, c in enumerate(row) if c)
    t = "<title>%s</title>" % escape(title) if title else ""
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" '
            'shape-rendering="crispEdges">%s<rect width="100%%" height="100%%" fill="#fff"/>'
            '<path d="%s" fill="#000"/></svg>' % (n, n, n * scale, n * scale, t, path))
