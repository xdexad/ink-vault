/* Status LEDs of the NUCLEO-C5A3ZG: LD2 red (PG1) and LD3 blue (PG2),
 * active low (LED on when the pin is LOW). LD1 green (PA5) is not usable:
 * PA5 is the e-paper SPI clock.
 *
 * Each LED runs a repeating pattern; leds_flash() overlays a short burst of
 * flashes and then returns to the pattern. Non-blocking: call leds_poll()
 * from the main loop.
 *
 * Meaning: blue on = unlocked, red blinking =
 * waiting for confirmation / typing, red on = locked out / wipe warning. */
#ifndef LEDS_H
#define LEDS_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
  LED_RED = 0,
  LED_BLUE,
  LED_COUNT,
} led_id_t;

typedef enum {
  LED_OFF = 0,
  LED_ON,
  LED_BLINK_SLOW,   /* 500 ms on / 500 ms off */
  LED_BLINK_FAST,   /* 100 ms on / 100 ms off */
  LED_HEARTBEAT,    /* 50 ms flash every 2 s ("alive") */
  LED_DOUBLE_PULSE, /* two 60 ms flashes every 1.5 s ("attention") */
  LED_MODE_COUNT,
} led_mode_t;

void leds_init(void);
void leds_poll(void);
void leds_set(led_id_t led, led_mode_t mode);
led_mode_t leds_get(led_id_t led);
/* Both LEDs steady (off or on), no flashes running: nothing to update while the chip sleeps. */
bool leds_static(void);
/* count short flashes (60 ms on / 120 ms off), then back to the pattern. */
void leds_flash(led_id_t led, uint8_t count);

const char *leds_mode_name(led_mode_t mode);
/* Parse a mode name ("off", "on", "slow", "fast", "beat", "pulse");
 * returns LED_MODE_COUNT if unknown. */
led_mode_t leds_mode_from_name(const char *name);

#endif /* LEDS_H */
