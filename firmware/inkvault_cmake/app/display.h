/* Display service (see display.c). */
#ifndef DISPLAY_H
#define DISPLAY_H

#include <stdbool.h>
#include <stdint.h>

/* Draw the current UI screen into the gfx buffers; full = the frame will be
 * shown with a FULL refresh (red visible), else PARTIAL (dither red). */
typedef void (*display_render_fn)(bool full);
/* True if the current UI screen should be shown with a FULL refresh. */
typedef bool (*display_full_fn)(void);

void display_init(void);
void display_set_renderer(display_render_fn render_fn, display_full_fn wants_full);
/* Name of the screen being drawn (for the slowest-frame line of 'info'). */
typedef const char *(*display_name_fn)(void);
void display_set_screen_namer(display_name_fn name_fn);
/* False while the UI cannot draw yet (the entry list is being rebuilt in slices): the refresh waits. */
typedef bool (*display_ready_fn)(void);
void display_set_ready(display_ready_fn ready_fn);
/* Ask for a redraw; full forces a FULL refresh. */
void display_request(bool full);
/* Fast B/W cleanup instead of a FULL (~1.6 s): clears the ghost of a secret without red. */
void display_request_clean(void);
/* Ghosting cleanup policy: 0 rare (200 partials / 10 min idle), 1 normal (50 / 2 min), 2 off. */
void display_set_full_mode(uint8_t mode);
/* Dark theme: the black/white plane is inverted on the way to the panel (red is kept). */
void display_set_invert(bool on);
bool display_inverted(void);
/* Call from the main loop. */
void display_poll(void);
/* A button was used (activity timer, stops the restore cycle). */
void display_user_input(void);
/* True while a refresh is pending or running. */
bool display_busy(void);
/* A frame waits to be drawn. */
bool display_dirty(void);
/* After a restart with an image still on the panel: render the current UI
 * screen (= what the panel shows) as the "old" image, so the next refresh
 * can be PARTIAL instead of FULL. Call right after display_init. */
void display_prime_shown(void);
bool display_restoring(void);
/* Panel cleaning ("restore"): FULL refreshes in solid colours and patterns against ghosting, until a button
 * (display_user_input), display_restore_stop or the time limit. kind: "all", "solid" or "pattern"; minutes 1..600. */
bool display_restore_start(uint32_t minutes, const char *kind);
void display_restore_stop(void);
#define DISPLAY_RESTORE_MAX_MIN 600u   /* 10 h: an overnight run; the panel never cycles longer */
/* Panel deep sleep (before Standby). */
bool display_sleep(void);
void display_print_info(void);

void display_cmd_epd(int argc, char **argv);
void display_cmd_rot(int argc, char **argv);
void display_cmd_fb(int argc, char **argv);

#endif /* DISPLAY_H */
