/* UART console on USART2 (ST-LINK VCP, PA2/PA3, 115200 8N1).
 * RX is interrupt driven into a ring buffer, TX is blocking.
 * An auxiliary channel (USB CDC) can mirror the console, see console_set_aux(). */
#ifndef CONSOLE_H
#define CONSOLE_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

typedef void (*console_cmd_fn)(int argc, char **argv);

typedef struct {
  const char *name;
  const char *help;
  console_cmd_fn fn;
} console_cmd_t;

void console_init(const console_cmd_t *cmds, uint32_t count);
/* Call from the main loop: handles received characters and runs commands. */
void console_poll(void);

void console_putc(char c);
/* Wait until all buffered output has left the UART (before a reset or Standby). */
void console_flush(void);
/* Nothing waits to be sent and nothing was received for `ms` (before Stop mode: the UART does not receive there). */
bool console_quiet_for(uint32_t ms);
/* Something was received since the start (someone uses the console). */
bool console_in_use(void);
/* Bytes that were sent by polling because the output ring was full. */
uint32_t console_tx_waits(void);
void console_puts(const char *s);
void console_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void console_print_help(void);
/* Inside a command: the untokenised text after the command name and one
 * space (keeps repeated spaces; not limited by the argv count). */
const char *console_rest(void);

/* Optional second channel (e.g. USB CDC): output is mirrored to it and its
 * input is handled like UART input. Pass NULLs to detach. */
typedef size_t (*console_aux_read_fn)(uint8_t *buf, size_t max);
typedef size_t (*console_aux_write_fn)(const uint8_t *buf, size_t len);
void console_set_aux(console_aux_read_fn rd, console_aux_write_fn wr);

#endif /* CONSOLE_H */
