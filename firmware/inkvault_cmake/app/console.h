/* UART console on USART2 (ST-LINK VCP, PA2/PA3, 115200 8N1).
 * RX is interrupt driven into a ring buffer, TX is blocking. */
#ifndef CONSOLE_H
#define CONSOLE_H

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
void console_puts(const char *s);
void console_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void console_print_help(void);

#endif /* CONSOLE_H */
