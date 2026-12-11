/* Four push buttons and the gesture engine.
 *
 * Wiring: each button sits between a "drive" GPIO held LOW by the generated
 * GPIO init and an input with pull-up. Pressed = input reads LOW.
 *
 *   BTN1  PH4 (drive) - PH5 (in)   Arduino A0-A1   left thumb, upper
 *   BTN2  PB0 (drive) - PA4 (in)   Arduino A2-A3   left thumb, lower
 *   BTN3  PA10 (drive) - PB3 (in)  Arduino D2-D3   right thumb, lower
 *   BTN4  PB4 (drive) - PA0 (in)   Arduino D4-D5   right thumb, upper (PA0 = WKUP)
 *
 * Pipeline: raw input -> 25 ms debounce -> logical level (physical OR the
 * console emulation) -> gesture recogniser -> event queue.
 *
 * Events per button:
 *   DOWN / UP  immediately on every debounced edge (for screens that want
 *              instant feedback, e.g. the Grid PIN).
 *   SHORT      click released before long_ms. If double detection is enabled
 *              for this button, SHORT is delayed by double_ms to see whether
 *              a second click follows.
 *   DOUBLE     two clicks, the second starting within double_ms.
 *   LONG       fires once while held for long_ms (no SHORT afterwards).
 *   REPEAT     every repeat_ms while still held after LONG (0 = off).
 *   CHORD      a second button pressed while the first is still down and has
 *              not reached LONG. Both buttons are then consumed until all
 *              buttons are released (no SHORT/LONG for them).
 *
 * The console emulation drives the same recogniser with timed virtual
 * presses, so "press", "long", "double" and "chord" test the real logic. */
#ifndef BUTTONS_H
#define BUTTONS_H

#include <stdbool.h>
#include <stdint.h>

#define BUTTON_COUNT 4u
#define BUTTON_MASK(b)  ((uint8_t)(1u << ((b) - 1u)))   /* b = 1..BUTTON_COUNT */
#define BUTTON_MASK_ALL ((uint8_t)((1u << BUTTON_COUNT) - 1u))

typedef enum {
  BTN_EVT_NONE = 0,
  BTN_EVT_DOWN,
  BTN_EVT_UP,
  BTN_EVT_SHORT,
  BTN_EVT_DOUBLE,
  BTN_EVT_LONG,
  BTN_EVT_REPEAT,
  BTN_EVT_CHORD,
} button_evt_type_t;

typedef struct {
  button_evt_type_t type;
  uint8_t button;    /* 1..BUTTON_COUNT; CHORD: the lower-numbered button */
  uint8_t mask;      /* buttons involved (BUTTON_MASK bits); CHORD has two */
  bool virtual_src;  /* produced by the console emulation */
} button_evt_t;

typedef struct {
  uint16_t long_ms;    /* hold time for LONG */
  uint16_t double_ms;  /* max gap between the clicks of a DOUBLE */
  uint16_t repeat_ms;  /* REPEAT period after LONG, 0 = no repeat */
} buttons_timing_t;

void buttons_init(void);
/* Sample, debounce, run the emulation script and the recogniser.
 * Call from the main loop as often as possible. */
void buttons_poll(void);
/* Pop the next event; returns false when the queue is empty. */
bool buttons_get_event(button_evt_t *evt);

/* Logical state (debounced physical OR emulated) of a button. */
bool buttons_is_pressed(uint8_t button);
/* Raw (not debounced) physical input level, true = pressed. */
bool buttons_raw_pressed(uint8_t button);

void buttons_get_timing(buttons_timing_t *t);
void buttons_set_timing(const buttons_timing_t *t);
/* Buttons that detect DOUBLE (others report SHORT without delay). */
void buttons_set_double_mask(uint8_t mask);
uint8_t buttons_get_double_mask(void);
/* Events dropped because the queue was full (since boot). */
uint32_t buttons_dropped_events(void);

/* Console emulation: queue timed virtual presses (run by buttons_poll).
 * Return false if the script queue is full. */
bool buttons_emulate_click(uint8_t button);
bool buttons_emulate_long(uint8_t button, uint16_t hold_ms);
bool buttons_emulate_double(uint8_t button);
bool buttons_emulate_chord(uint8_t a, uint8_t b, uint16_t hold_ms);
/* Hold a; 1.5 s later press b on top of it for b_ms (0: a click), then a alone for 2 s more. */
bool buttons_emulate_over(uint8_t a, uint8_t b, uint16_t b_ms);

const char *buttons_evt_name(button_evt_type_t type);

#endif /* BUTTONS_H */
