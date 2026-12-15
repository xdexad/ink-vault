/* Console commands, split out of app.c by area (console/cmd_*.c). The table is in app.c. */
#ifndef CMDS_H
#define CMDS_H

#include <stdbool.h>
#include <stdint.h>

void print_time(void);
void cmd_time(int argc, char **argv);
void cmd_selftest(int argc, char **argv);
void cmd_mpu(int argc, char **argv);
void cmd_kc(int argc, char **argv);
void cmd_pvd(int argc, char **argv);
void cmd_tamp(int argc, char **argv);
void cmd_fp(int argc, char **argv);



void cmd_dfu(int argc, char **argv);
void cmd_focus(int argc, char **argv);   /* every build: the focus timer has no secrets */
#if INKVAULT_DEV_COMMANDS
void cmd_press(int argc, char **argv);
void cmd_long(int argc, char **argv);
void cmd_double(int argc, char **argv);
void cmd_chord(int argc, char **argv);
void cmd_over(int argc, char **argv);
void cmd_led(int argc, char **argv);
void cmd_icache(int argc, char **argv);
void cmd_rng(int argc, char **argv);
void cmd_ui(int argc, char **argv);
void cmd_sleep(int argc, char **argv);
void cmd_reset(int argc, char **argv);
void cmd_usb(int argc, char **argv);
void cmd_type(int argc, char **argv);
void cmd_msc(int argc, char **argv);
void cmd_kbd(int argc, char **argv);
void cmd_nvm(int argc, char **argv);
void cmd_vault(int argc, char **argv);
void cmd_audit(int argc, char **argv);
void cmd_entry(int argc, char **argv);
void cmd_totp(int argc, char **argv);
void cmd_gen(int argc, char **argv);
void cmd_backup(int argc, char **argv);
void cmd_identity(int argc, char **argv);
void cmd_pair(int argc, char **argv);
void cmd_fill(int argc, char **argv);
#endif

#endif /* CMDS_H */
