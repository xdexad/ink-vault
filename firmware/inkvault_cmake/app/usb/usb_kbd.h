/* USB HID boot keyboard: types text into the host (US layout).
 *
 * Every character is one key-press report followed by an all-keys-up
 * report, so repeated characters work. Typing is paced by the host's
 * interrupt polling (5 ms), a minimum gap between reports and an optional
 * extra delay per character.
 * Host Caps Lock (LED output report) is compensated for letters.
 * The text buffer is wiped after typing or abort. */
#ifndef USB_KBD_H
#define USB_KBD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "usb_core.h"

#define USB_KBD_LED_NUM    0x01u
#define USB_KBD_LED_CAPS   0x02u
#define USB_KBD_LED_SCROLL 0x04u

extern const usb_class_t usb_kbd_class;

/* Queue text to type. Returns the number of characters accepted
 * (0 if the device is not configured or the queue is full). */
size_t usb_kbd_type(const char *text, size_t len);
bool usb_kbd_busy(void);
/* Stop typing, release all keys, wipe the queue. */
void usb_kbd_abort(void);
void usb_kbd_set_char_delay(uint16_t ms);
uint16_t usb_kbd_get_char_delay(void);
/* Minimum time between two HID reports (default 10 ms): GNOME lost Shift
 * now and then with back-to-back 5 ms reports. */
void usb_kbd_set_report_gap(uint16_t ms);
uint16_t usb_kbd_get_report_gap(void);
/* Wait after a Shift press/release report before the next one (default 30 ms). */
void usb_kbd_set_mod_settle(uint16_t ms);
uint16_t usb_kbd_get_mod_settle(void);
/* Host keyboard LEDs (Num/Caps/Scroll Lock). */
uint8_t usb_kbd_host_leds(void);
uint32_t usb_kbd_skipped(void);   /* characters that cannot be typed */
/* Call from the main loop. */
void usb_kbd_poll(void);

#endif /* USB_KBD_H */
