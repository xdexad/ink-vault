/* Supply monitor (PVD, runtime only: nothing is written to option bytes).
 *
 * The programmable voltage detector compares VDD with a fixed threshold
 * (about 2.93 V falling, 3.04 V rising; datasheet VPVD). When the supply
 * drops below it, for example while the board is being unplugged, the
 * device locks at once: the vault key and every decrypted value are wiped,
 * typing stops and the lock screen is requested. Nothing is written to
 * flash on this path (no settings commit at low voltage), and the screen
 * refresh only completes if the supply holds long enough.
 *
 * The interrupt (EXTI line 16) only records the event; pvd_poll() in the
 * main loop acts on it within one loop iteration, so the lock never runs
 * in the middle of a vault or crypto operation. */
#ifndef PVD_H
#define PVD_H

#include <stdbool.h>
#include <stdint.h>

void pvd_init(void);
/* Main loop: true once per supply drop (the caller locks). */
bool pvd_poll(void);
/* VDD is below the threshold right now. */
bool pvd_low(void);
bool pvd_enabled(void);
/* Supply drops seen since start, and the uptime (ms) of the last one (0 = none). */
uint32_t pvd_events(void);
uint32_t pvd_last_ms(void);
/* Console test: raise the PVD interrupt by software (EXTI SWIER), as a real drop would. */
void pvd_simulate(void);

#endif
