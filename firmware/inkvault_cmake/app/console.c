/* UART console, see console.h.
 *
 * USART2 is configured by the generated mx_usart2_uart_init() (115200 8N1,
 * PA2/PA3). This module adds the RX and TX interrupts and talks to the data
 * registers directly, so the HAL UART state machine is not involved.
 * Output goes through a ring buffer drained by the TXE interrupt, so a print
 * costs microseconds instead of ~87 us per character in the main loop. When
 * the ring is full, unprivileged code waits for the interrupt; privileged code
 * (kernel, interrupts off) sends one byte itself.
 *
 * Privilege split (kernel.h): the kernel prints through console_putc too, so
 * that path follows no pointer kept in application RAM: ring indices are
 * masked on every use (also in the interrupt handler) and the USB console is
 * fed from a second ring that the application drains in console_poll(). */
#include "console.h"
#include "power.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "main.h"

#define RX_BUF_SIZE   256u               /* power of two */
#define TX_BUF_SIZE   2048u              /* power of two */
#define AUX_BUF_SIZE  1024u              /* power of two: output for the USB console */
#define LINE_MAX      96u
#define ARGV_MAX      8u

static volatile uint8_t rx_buf[RX_BUF_SIZE];
static volatile uint32_t rx_head;        /* written by ISR */
static volatile uint32_t rx_tail;        /* written by main loop */
static volatile uint32_t rx_overruns;
static uint32_t last_rx_ms;              /* main loop: last byte read (UART or USB console) */

static volatile uint8_t tx_buf[TX_BUF_SIZE];
static volatile uint32_t tx_head;        /* written by the printing code */
static volatile uint32_t tx_tail;        /* written by ISR (or by a full-ring writer, IRQs off) */
static volatile uint32_t tx_waits;       /* bytes sent by polling because the ring was full */

#if INKVAULT_USB_CONSOLE
static volatile uint8_t aux_buf[AUX_BUF_SIZE];
static volatile uint32_t aux_head;       /* written by the printing code */
static volatile uint32_t aux_tail;       /* written by console_poll */
#endif

static char line[LINE_MAX];
static char raw_line[LINE_MAX];   /* untokenised copy for console_rest() */
static uint32_t line_len;

static console_aux_read_fn aux_read;
static console_aux_write_fn aux_write;

static const console_cmd_t *cmd_table;
static uint32_t cmd_count;

void USART2_IRQHandler(void)
{
  uint32_t isr = USART2->ISR;

  if (isr & (USART_ISR_ORE | USART_ISR_FE | USART_ISR_NE)) {
    if (isr & USART_ISR_ORE) {
      rx_overruns++;
    }
    USART2->ICR = USART_ICR_ORECF | USART_ICR_FECF | USART_ICR_NECF;
  }
  if ((USART2->CR1 & USART_CR1_TXEIE) != 0u) {
    while ((USART2->ISR & USART_ISR_TXE) != 0u && (tx_tail & (TX_BUF_SIZE - 1u)) != (tx_head & (TX_BUF_SIZE - 1u))) {
      uint32_t t = tx_tail & (TX_BUF_SIZE - 1u);
      USART2->TDR = tx_buf[t];
      tx_tail = (t + 1u) & (TX_BUF_SIZE - 1u);
    }
    if ((tx_tail & (TX_BUF_SIZE - 1u)) == (tx_head & (TX_BUF_SIZE - 1u))) USART2->CR1 &= ~USART_CR1_TXEIE;
  }
  while (USART2->ISR & USART_ISR_RXNE) {
    uint8_t c = (uint8_t)USART2->RDR;
    uint32_t h = rx_head & (RX_BUF_SIZE - 1u);
    uint32_t next = (h + 1u) & (RX_BUF_SIZE - 1u);
    if (next != (rx_tail & (RX_BUF_SIZE - 1u))) {
      rx_buf[h] = c;
      rx_head = next;
    } else {
      rx_overruns++;
    }
  }
}

/* Privileged caller (kernel, interrupt handler, start-up): may mask interrupts. */
/* TXE wait bound in loop passes: well over one character time at 115200 baud and 144 MHz. */
#define TXE_SPIN_MAX 200000u

static bool privileged(void)
{
  return __get_IPSR() != 0u || (__get_CONTROL() & CONTROL_nPRIV_Msk) == 0u;
}

void console_init(const console_cmd_t *cmds, uint32_t count)
{
  cmd_table = cmds;
  cmd_count = count;
  rx_head = rx_tail = 0;
  tx_head = tx_tail = 0;
  line_len = 0;

  USART2->ICR = USART_ICR_ORECF | USART_ICR_FECF | USART_ICR_NECF;
  /* HAL2 HAL_UART_SetConfig() leaves UE = 0 (the HAL enables the USART only
   * around its own transfers), so enable it here for register-level use. */
  USART2->CR1 |= USART_CR1_RXNEIE | USART_CR1_TE | USART_CR1_RE | USART_CR1_UE;
  NVIC_SetPriority(USART2_IRQn, 5);
  NVIC_EnableIRQ(USART2_IRQn);
}

void console_set_aux(console_aux_read_fn rd, console_aux_write_fn wr)
{
  aux_read = rd;
  aux_write = wr;
}

void console_putc(char c)
{
  if (c == '\n') {
    console_putc('\r');
  }
#if INKVAULT_USB_CONSOLE
  uint32_t ah = aux_head & (AUX_BUF_SIZE - 1u), an = (ah + 1u) & (AUX_BUF_SIZE - 1u);
  if (an != (aux_tail & (AUX_BUF_SIZE - 1u))) {   /* drops when full */
    aux_buf[ah] = (uint8_t)c;
    aux_head = an;
  }
#endif
  uint32_t head = tx_head & (TX_BUF_SIZE - 1u);
  uint32_t next = (head + 1u) & (TX_BUF_SIZE - 1u);
  if (privileged()) {
    uint32_t pm = __get_PRIMASK();
    __disable_irq();
    while (next == (tx_tail & (TX_BUF_SIZE - 1u))) {   /* full: send the oldest byte ourselves */
      /* Bounded: USART2 is reachable by the unprivileged application, which must not be
       * able to stall the kernel with interrupts masked (about 10 character times). */
      for (uint32_t n = 0; (USART2->ISR & USART_ISR_TXE) == 0u && n < TXE_SPIN_MAX; n++) {
      }
      uint32_t t = tx_tail & (TX_BUF_SIZE - 1u);
      USART2->TDR = tx_buf[t];                         /* dropped if the UART is stuck */
      tx_tail = (t + 1u) & (TX_BUF_SIZE - 1u);
      tx_waits++;
    }
    tx_buf[head] = (uint8_t)c;
    tx_head = next;
    USART2->CR1 |= USART_CR1_TXEIE;
    if (pm == 0u) __enable_irq();
    return;
  }
  /* Unprivileged: interrupts cannot be masked; the TXE interrupt is the only reader. */
  if (next == (tx_tail & (TX_BUF_SIZE - 1u))) {
    tx_waits++;
    while (next == (tx_tail & (TX_BUF_SIZE - 1u))) {
      USART2->CR1 |= USART_CR1_TXEIE;
    }
  }
  tx_buf[head] = (uint8_t)c;
  tx_head = next;
  USART2->CR1 |= USART_CR1_TXEIE;
}

bool console_in_use(void)
{
  return last_rx_ms != 0u;
}

bool console_quiet_for(uint32_t ms)
{
  return (tx_tail & (TX_BUF_SIZE - 1u)) == (tx_head & (TX_BUF_SIZE - 1u)) && (HAL_GetTick() - last_rx_ms) >= ms;
}

void console_flush(void)
{
  uint32_t t0 = HAL_GetTick();
  bool masked = privileged() && __get_PRIMASK() != 0u;
  /* With interrupts masked the tick stands still: also bounded by a spin count. */
  uint32_t spin = 0, spin_max = 4000000u;            /* about the 500 ms of the tick limit */
  while ((tx_tail & (TX_BUF_SIZE - 1u)) != (tx_head & (TX_BUF_SIZE - 1u)) && (HAL_GetTick() - t0) < 500u &&
         spin++ < spin_max) {
    if (masked && (USART2->ISR & USART_ISR_TXE) != 0u) {   /* IRQs off: drain here */
      uint32_t t = tx_tail & (TX_BUF_SIZE - 1u);
      USART2->TDR = tx_buf[t];
      tx_tail = (t + 1u) & (TX_BUF_SIZE - 1u);
    }
  }
  while ((USART2->ISR & USART_ISR_TC) == 0u && (HAL_GetTick() - t0) < 500u && spin++ < spin_max) {
  }
}

uint32_t console_tx_waits(void)
{
  return tx_waits;
}

void console_puts(const char *s)
{
  while (*s) {
    console_putc(*s++);
  }
}

void console_printf(const char *fmt, ...)
{
  char buf[192];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  console_puts(buf);
}

const char *console_rest(void)
{
  const char *p = raw_line;
  while (*p == ' ') p++;
  while (*p && *p != ' ') p++;   /* command name */
  if (*p == ' ') p++;            /* one separator */
  return p;
}

void console_print_help(void)
{
  console_puts("Commands:\n");
  for (uint32_t i = 0; i < cmd_count; i++) {
    console_printf("  %-8s %s\n", cmd_table[i].name, cmd_table[i].help);
  }
}

static void prompt(void)
{
  console_puts("> ");
}

static void run_line(void)
{
  char *argv[ARGV_MAX];
  int argc = 0;
  char *p = line;

  line[line_len] = '\0';
  memcpy(raw_line, line, line_len + 1u);
  while (*p && argc < (int)ARGV_MAX) {
    while (*p == ' ') {
      *p++ = '\0';
    }
    if (*p == '\0') {
      break;
    }
    argv[argc++] = p;
    while (*p && *p != ' ') {
      p++;
    }
  }
  if (argc == 0) {
    return;
  }
  for (uint32_t i = 0; i < cmd_count; i++) {
    if (strcmp(argv[0], cmd_table[i].name) == 0) {
      cmd_table[i].fn(argc, argv);
      return;
    }
  }
  console_printf("unknown command '%s', type 'help'\n", argv[0]);
}

void console_poll(void)
{
  static uint32_t reported_overruns;

  if (rx_overruns != reported_overruns) {
    reported_overruns = rx_overruns;
    console_printf("\n[console] RX overrun (%lu)\n", (unsigned long)reported_overruns);
  }

#if INKVAULT_USB_CONSOLE
  /* Output for the USB console (also what the kernel printed). */
  while (aux_tail != aux_head) {
    uint32_t t = aux_tail & (AUX_BUF_SIZE - 1u), h = aux_head & (AUX_BUF_SIZE - 1u);
    uint32_t n = (h > t ? h : AUX_BUF_SIZE) - t;
    uint8_t chunk[64];
    if (n > sizeof(chunk)) n = sizeof(chunk);
    for (uint32_t i = 0; i < n; i++) chunk[i] = aux_buf[t + i];
    size_t done = aux_write != NULL ? aux_write(chunk, n) : 0u;
    if (done == 0u) {
      aux_tail = h;                   /* no host or its ring is full: drop, as before */
      break;
    }
    aux_tail = (t + (uint32_t)done) & (AUX_BUF_SIZE - 1u);
  }
#endif

  for (;;) {
    char c;
    if ((rx_tail & (RX_BUF_SIZE - 1u)) != (rx_head & (RX_BUF_SIZE - 1u))) {
      uint32_t t = rx_tail & (RX_BUF_SIZE - 1u);
      c = (char)rx_buf[t];
      rx_tail = (t + 1u) & (RX_BUF_SIZE - 1u);
    } else {
      uint8_t b;
      if (aux_read == NULL || aux_read(&b, 1) == 0u) {
        break;
      }
      c = (char)b;
    }

    power_note_activity();
    last_rx_ms = HAL_GetTick() | 1u;   /* never 0: 0 = nothing received since the start */
    if (c == '\r' || c == '\n') {
      console_putc('\n');
      run_line();
      /* Lines may carry secrets (e.g. 'type'): wipe them. */
      memset(line, 0, sizeof(line));
      memset(raw_line, 0, sizeof(raw_line));
      line_len = 0;
      prompt();
    } else if (c == '\b' || c == 0x7F) {
      if (line_len > 0) {
        line_len--;
        console_puts("\b \b");
      }
    } else if (c >= 0x20 && c < 0x7F && line_len < LINE_MAX - 1u) {
      line[line_len++] = c;
      console_putc(c);
    }
  }
}
