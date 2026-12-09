/* Console commands of development builds: encrypted link / paired computers and the
 * companion fill state. Never in the demo build. */
#include "cmds.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "build_info.h"
#include "autotype.h"
#include "backup.h"
#include "boot_dfu.h"
#include "buttons.h"
#include "console.h"
#include "crypto.h"
#include "display.h"
#include "epd_ssd1680.h"
#include "fault.h"
#include "leds.h"
#include "link.h"
#include "link_fill.h"
#include "link_pairs.h"
#include "link_secure.h"
#include "ecc_p256.h"
#include "main.h"
#include "mx_icache.h"
#include "nvm.h"
#include "ramdisk.h"
#include "rtc_clock.h"
#include "base32.h"
#include "entries.h"
#include "otp.h"
#include "otp_entry.h"
#include "power.h"
#include "pwgen.h"
#include "wordlist.h"
#if INKVAULT_GAMES
#include "tetris.h"
#endif
#include "usb.h"
#include "settings.h"
#include "ui.h"
#include "vault.h"
#include "version.h"
#include "vlog.h"

#if INKVAULT_DEV_COMMANDS

/* pair [test]: encrypted link state (no keys); test = P-256 on the PKA self-test. */
void cmd_pair(int argc, char **argv)
{
  char line[96];
  if (argc > 1 && strcmp(argv[1], "test") == 0) {
    uint32_t t0 = HAL_GetTick();
    bool ok = ecc_p256_selftest();
    console_printf("p256     self-test %s (%lu ms: G check, point check, 2 key pairs, 2 ECDH)\n", ok ? "passed" : "FAILED",
                   (unsigned long)(HAL_GetTick() - t0));
  }
#if INKVAULT_SECURE_LINK
  if (argc > 1 && strcmp(argv[1], "forget") == 0) {
    bool ok = link_pairs_forget();
    if (ok) link_secure_end();
    console_printf("paired computers: %s\n", ok ? "forgotten" : "ERROR");
  }
  link_pair_info_t l[LINK_PAIRS_MAX];
  uint8_t n = link_pairs_list(l);
  for (uint8_t i = 0; i < n; i++) {
    console_printf("pair %u   id %02X%02X%02X%02X.. created %lu\n", (unsigned)(i + 1u), l[i].id[0], l[i].id[1],
                   l[i].id[2], l[i].id[3], (unsigned long)l[i].created);
  }
#endif
  link_secure_status(line, sizeof(line));
  console_printf("%s\n", line);
}

/* fill [stop]: state of the companion fill (no values); stop ends it. */
void cmd_fill(int argc, char **argv)
{
  char line[120];
  if (argc > 1 && strcmp(argv[1], "stop") == 0) {
    link_fill_cancel();
  } else if (argc > 1) {
    console_puts("usage: fill [stop]\n");
    return;
  }
  link_fill_status(line, sizeof(line));
  console_printf("%s\n", line);
}

#endif /* INKVAULT_DEV_COMMANDS */
