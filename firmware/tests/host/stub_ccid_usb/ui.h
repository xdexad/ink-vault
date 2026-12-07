/* Host-test stand-in for ui.h (test_ccid_usb.c): only the confirmation screen API. */
#ifndef UI_H
#define UI_H
#include <stdbool.h>
#include <stdint.h>
bool ui_link_ask(const char *head, const char *const lines[5]);
int ui_link_answer(void);
void ui_link_done(const char *msg1, const char *msg2, bool to_list);
#endif
