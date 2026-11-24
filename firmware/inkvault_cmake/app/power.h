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

/* Enter Standby now. The caller has stopped USB and put the panel to
 * deep sleep. Does not return (wake-up = reset; a failed entry resets). */
void power_enter_standby(void) __attribute__((noreturn));

#endif /* POWER_H */
