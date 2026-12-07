/* Host tests for the USB descriptors and the US keymap.
 * Build and run: firmware/tests/host/run.sh */
#include <stdio.h>
#include <string.h>

#include "usb_desc.h"
#include "usb_keymap.h"

uint32_t test_uid[3] = { 0x005E000Du, 0x31355108u, 0x37323433u };
const usb_class_t usb_kbd_class = { .name = "kbd", .if_first = 0, .if_count = 1 };
const usb_class_t usb_cdc_link_class = { .name = "cdc", .if_first = 1, .if_count = 2 };
const usb_class_t usb_cdc_console_class = { .name = "con", .if_first = 4, .if_count = 2 };
const usb_class_t usb_msc_class = { .name = "msc", .if_first = 3, .if_count = 1 };
const usb_class_t usb_ccid_class = { .name = "ccid", .if_first = 6, .if_count = 1 };

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                           printf(__VA_ARGS__); printf("\n"); } } while (0)

static void test_keymap(void)
{
  uint16_t seen[256] = { 0 };
  for (int c = 0x20; c <= 0x7E; c++) {
    uint8_t m, k;
    CHECK(usb_keymap_ascii((char)c, &m, &k), "no mapping for '%c'", c);
    CHECK(k >= 0x04 && k <= 0x38, "'%c' -> odd usage 0x%02X", c, k);
    uint16_t id = (uint16_t)((m << 8) | k);
    for (int d = 0x20; d < c; d++) {
      CHECK(seen[d] != id, "'%c' and '%c' share mod 0x%02X key 0x%02X", c, d, m, k);
    }
    seen[c] = id;
  }
  struct { char c; uint8_t m, k; } ref[] = {
    { 'a', 0, 0x04 }, { 'z', 0, 0x1D }, { 'A', 2, 0x04 }, { '1', 0, 0x1E }, { '0', 0, 0x27 },
    { '!', 2, 0x1E }, { '@', 2, 0x1F }, { ' ', 0, 0x2C }, { '-', 0, 0x2D }, { '_', 2, 0x2D },
    { '\\', 0, 0x31 }, { '|', 2, 0x31 }, { '\'', 0, 0x34 }, { '"', 2, 0x34 }, { '`', 0, 0x35 },
    { '~', 2, 0x35 }, { '/', 0, 0x38 }, { '?', 2, 0x38 }, { '\n', 0, 0x28 }, { '\t', 0, 0x2B },
  };
  for (size_t i = 0; i < sizeof(ref) / sizeof(ref[0]); i++) {
    uint8_t m, k;
    usb_keymap_ascii(ref[i].c, &m, &k);
    CHECK(m == ref[i].m && k == ref[i].k, "'%c' -> %02X/%02X, want %02X/%02X", ref[i].c, m, k,
          ref[i].m, ref[i].k);
  }
  uint8_t m, k;
  CHECK(!usb_keymap_ascii((char)0xC3, &m, &k), "non-ASCII must be rejected");
}

static void test_descriptors(void)
{
  uint16_t len;
  const uint8_t *d = usb_desc_device(&len);
  CHECK(len == 18 && d[0] == 18 && d[1] == 1, "device descriptor");
  CHECK(d[7] == 64, "EP0 size");

  const uint8_t *c = usb_desc_config(&len);
  CHECK(c[1] == 2, "config type");
  CHECK((uint16_t)(c[2] | (c[3] << 8)) == len, "wTotalLength %u != %u", c[2] | (c[3] << 8), len);
  int ifs = 0, eps = 0, pos = 0;
  while (pos < len) {
    CHECK(c[pos] >= 2 && pos + c[pos] <= len, "bad descriptor at %d", pos);
    if (c[pos] < 2) break;
    if (c[pos + 1] == 4) ifs++;
    if (c[pos + 1] == 5) {
      eps++;
      CHECK(c[pos] == 7, "endpoint length");
    }
    if (c[pos + 1] == 4) {
      int n_ep = c[pos + 4], p = pos + c[pos], found = 0;
      while (p < len && c[p + 1] != 4 && c[p + 1] != 11) {
        if (c[p + 1] == 5) found++;
        p += c[p];
      }
      CHECK(found == n_ep, "interface %d declares %d endpoints, has %d", c[pos + 2], n_ep, found);
    }
    pos += c[pos];
  }
  CHECK(pos == len, "descriptors do not add up to wTotalLength");
  CHECK(ifs == c[4] && ifs == USB_IF_COUNT, "bNumInterfaces %d, found %d", c[4], ifs);
#ifndef INKVAULT_CCID
#define INKVAULT_CCID 0
#endif
  CHECK(eps == (INKVAULT_USB_CONSOLE ? 9 : 6) + (INKVAULT_CCID ? 2 : 0), "endpoint count %d", eps);

  const uint8_t *s = usb_desc_string(USB_STR_SERIAL, &len);
  CHECK(len == 2 + 48 && s[2] == '3' && s[4] == '7', "serial string");
  uint16_t rl;
  usb_desc_kbd_report(&rl);
  const uint8_t *h = usb_desc_kbd_hid(&len);
  CHECK(rl == 63 && h[7] == rl, "report descriptor length %u / HID desc %u", rl, h[7]);
}

int main(void)
{
  test_keymap();
  test_descriptors();
  printf("%s (%d failures)\n", fails ? "FAILED" : "OK", fails);
  return fails ? 1 : 0;
}
