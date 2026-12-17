/* Low-power idle of the main loop (unprivileged).
 *
 * Light sleep: when no work waits (no key, console byte or companion frame in the last 50 ms, no frame to draw,
 * no typing, no fill) the loop waits for the next interrupt (WFI, Sleep mode). The SysTick wakes it every
 * millisecond, so everything timed by the HAL tick runs as before; USB, UART and DMA wake it at once.
 *
 * Stop 0: when nobody uses the device (no key for 5 s, no USB host, the console quiet for a minute) and nothing
 * moves on the screen or the LEDs, the chip stops for up to a second at a time (power.h); a key wakes it at
 * once. The RAM stays, so this works while the vault is unlocked; the auto-lock and Standby keep their times. */
#ifndef IDLE_H
#define IDLE_H

/* End of each main-loop pass. */
void idle_wait(void);

/* Console: power [sleep on|off | stop on|off]. */
void idle_cmd(int argc, char **argv);

#endif /* IDLE_H */
