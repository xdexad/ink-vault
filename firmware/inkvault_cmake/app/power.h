/* Low power: Standby with wake-up on BTN4 (PA0 = WKUP1, falling edge).
 * Standby keeps only the RTC domain: RAM is lost and the chip restarts
 * from reset on wake-up (the vault is locked before anyway). Runtime PWR
 * registers only, nothing persistent (no option bytes). */
#ifndef POWER_H
#define POWER_H

#include <stdbool.h>
#include <stdint.h>

/* Early at start: notes whether this start is a wake-up from Standby,
 * clears the Standby/wake-up flags and releases the I/O retention. */
void power_init(void);
bool power_woke_from_standby(void);
/* Wake-up flags seen at start (PWR_WUSR, bit 0 = WKUP1). */
uint32_t power_wake_flags(void);

/* Something happened (button, console line, companion frame). */
void power_note_activity(void);
uint32_t power_idle_ms(void);

/* Stop 0 for up to `ms` (10..30000): RAM, registers and the I/O state stay; the RTC wake-up timer or a
 * button (EXTI) ends it, then the clocks are set up again (HSE, PSI 144 MHz) and the HAL tick is moved on by
 * the time slept, read from the RTC. Returns that time in ms; *why (may be NULL) says what woke the chip. The caller makes sure nothing needs the clocks:
 * no USB host, no transfer, the console quiet (its UART does not receive in Stop). */
enum { POWER_WAKE_OTHER = 0, POWER_WAKE_TIMER = 1, POWER_WAKE_BUTTON = 2, POWER_WAKE_CONSOLE = 3 };
/* console_rx: the console RX pin (PA3) wakes the chip instead of B3 (PB3, same EXTI line), for a console in use;
 * B3 is then seen at the next timer wake-up. */
uint32_t power_stop_ms(uint32_t ms, bool console_rx, uint8_t *why);

/* Enter Standby now. The caller has stopped USB and put the panel to
 * deep sleep. Does not return (wake-up = reset; a failed entry resets). */
void power_enter_standby(void) __attribute__((noreturn));

#endif /* POWER_H */
