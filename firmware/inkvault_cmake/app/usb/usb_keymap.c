/* US keyboard layout, see usb_keymap.h. Usage IDs: HID Usage Tables 1.7,
 * chapter 10 (Keyboard/Keypad page 0x07). */
#include "usb_keymap.h"

#define S 0x80u   /* needs Shift */

/* Printable ASCII 0x20..0x7E: usage ID, S = shifted. */
static const uint8_t ascii_map[95] = {
  /* 0x20 ' ' */ 0x2C,     /* '!' */ S | 0x1E, /* '"' */ S | 0x34, /* '#' */ S | 0x20,
  /* '$' */ S | 0x21,      /* '%' */ S | 0x22, /* '&' */ S | 0x24, /* ''' */ 0x34,
  /* '(' */ S | 0x26,      /* ')' */ S | 0x27, /* '*' */ S | 0x25, /* '+' */ S | 0x2E,
  /* ',' */ 0x36,          /* '-' */ 0x2D,     /* '.' */ 0x37,     /* '/' */ 0x38,
  /* '0' */ 0x27,          /* '1' */ 0x1E,     /* '2' */ 0x1F,     /* '3' */ 0x20,
  /* '4' */ 0x21,          /* '5' */ 0x22,     /* '6' */ 0x23,     /* '7' */ 0x24,
  /* '8' */ 0x25,          /* '9' */ 0x26,     /* ':' */ S | 0x33, /* ';' */ 0x33,
  /* '<' */ S | 0x36,      /* '=' */ 0x2E,     /* '>' */ S | 0x37, /* '?' */ S | 0x38,
  /* '@' */ S | 0x1F,
  /* 'A'..'Z' */
  S | 0x04, S | 0x05, S | 0x06, S | 0x07, S | 0x08, S | 0x09, S | 0x0A, S | 0x0B, S | 0x0C,
  S | 0x0D, S | 0x0E, S | 0x0F, S | 0x10, S | 0x11, S | 0x12, S | 0x13, S | 0x14, S | 0x15,
  S | 0x16, S | 0x17, S | 0x18, S | 0x19, S | 0x1A, S | 0x1B, S | 0x1C, S | 0x1D,
  /* '[' */ 0x2F,          /* '\' */ 0x31,     /* ']' */ 0x30,     /* '^' */ S | 0x23,
  /* '_' */ S | 0x2D,      /* '`' */ 0x35,
  /* 'a'..'z' */
  0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
  0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D,
  /* '{' */ S | 0x2F,      /* '|' */ S | 0x31, /* '}' */ S | 0x30, /* '~' */ S | 0x35,
};

bool usb_keymap_ascii(char c, uint8_t *modifier, uint8_t *keycode)
{
  uint8_t k;
  *modifier = 0;
  switch (c) {
    case '\n':
    case '\r': *keycode = HID_KEY_ENTER; return true;
    case '\t': *keycode = HID_KEY_TAB;   return true;
    case '\b': *keycode = HID_KEY_BKSP;  return true;
    case 0x1B: *keycode = HID_KEY_ESC;   return true;
    default: break;
  }
  if ((unsigned char)c < 0x20u || (unsigned char)c > 0x7Eu) {
    return false;
  }
  k = ascii_map[(unsigned char)c - 0x20u];
  *modifier = (k & S) ? HID_MOD_LSHIFT : 0u;
  *keycode = k & (uint8_t)~S;
  return true;
}
