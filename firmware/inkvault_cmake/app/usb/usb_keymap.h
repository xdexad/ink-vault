/* ASCII -> USB HID keyboard usage, US (English) layout only.
 * The host must have the US layout active. */
#ifndef USB_KEYMAP_H
#define USB_KEYMAP_H

#include <stdbool.h>
#include <stdint.h>

#define HID_MOD_LSHIFT  0x02u

#define HID_KEY_ENTER   0x28u
#define HID_KEY_ESC     0x29u
#define HID_KEY_BKSP    0x2Au
#define HID_KEY_TAB     0x2Bu
#define HID_KEY_SPACE   0x2Cu

/* Map a character (printable ASCII, '\n', '\r', '\t', '\b', ESC).
 * Returns false for characters a US keyboard cannot type. */
bool usb_keymap_ascii(char c, uint8_t *modifier, uint8_t *keycode);

#endif /* USB_KEYMAP_H */
