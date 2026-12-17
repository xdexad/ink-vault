"""qr.py against the C library the firmware uses (third_party/qrcodegen), module by module.

The C helper is compiled with the system C compiler; without one the comparison is skipped (the shape checks
still run)."""
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
from inkvault_agent.link import qr  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
QRC = os.path.join(ROOT, "firmware", "inkvault_cmake", "app", "third_party", "qrcodegen")
HELPER = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "qrcodegen.h"
int main(int argc, char **argv) {
  static uint8_t buf[qrcodegen_BUFFER_LEN_MAX], qr[qrcodegen_BUFFER_LEN_MAX];
  for (int a = 1; a < argc; a++) {
    size_t n = strlen(argv[a]) / 2;
    for (size_t i = 0; i < n; i++) { unsigned v; sscanf(argv[a] + 2 * i, "%2x", &v); buf[i] = (uint8_t)v; }
    if (!qrcodegen_encodeBinary(buf, n, qr, qrcodegen_Ecc_MEDIUM, 1, 40, qrcodegen_Mask_AUTO, true)) {
      puts("-"); continue;
    }
    int s = qrcodegen_getSize(qr);
    for (int y = 0; y < s; y++) {
      for (int x = 0; x < s; x++) putchar(qrcodegen_getModule(qr, x, y) ? '1' : '0');
      putchar(y + 1 < s ? ',' : '\n');
    }
  }
  return 0;
}
"""


def _payloads():
    rnd = random.Random(7)
    out = [b"", b"a", b"otpauth://totp/Example:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
           b"otpauth://totp/DevHub:tester?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=DevHub&algorithm=SHA256"
           b"&digits=8&period=60"]
    for n in (14, 15, 16, 31, 32, 60, 106, 107, 134, 180, 230, 271, 272, 370, 600):
        out.append(bytes(rnd.randrange(256) for _ in range(n)))
    return out


class QrTest(unittest.TestCase):
    def test_shape(self):
        m = qr.encode("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP")
        self.assertEqual(len(m), len(m[0]))
        self.assertEqual((len(m) - 17) % 4, 0)
        for x, y in ((0, 0), (6, 6), (len(m) - 1, 0), (0, len(m) - 1)):   # finder corners are dark
            self.assertTrue(m[y][x])
        self.assertIn("<svg", qr.to_svg(m, title="a<b"))
        self.assertIn("a&lt;b", qr.to_svg(m, title="a<b"))

    @unittest.skipUnless(shutil.which("cc"), "no C compiler")
    def test_same_as_the_c_library(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "qrhelper.c")
            with open(src, "w") as f:
                f.write(HELPER)
            exe = os.path.join(d, "qrhelper")
            subprocess.run(["cc", "-O1", "-I", QRC, src, os.path.join(QRC, "qrcodegen.c"), "-o", exe], check=True)
            pays = _payloads()
            out = subprocess.run([exe] + [p.hex() for p in pays], capture_output=True, text=True,
                                 check=True).stdout.splitlines()
        self.assertEqual(len(out), len(pays))
        for p, line in zip(pays, out):
            want = [[c == "1" for c in row] for row in line.split(",")]
            self.assertEqual(qr.encode(p), want, "payload of %d bytes" % len(p))


if __name__ == "__main__":
    unittest.main()
