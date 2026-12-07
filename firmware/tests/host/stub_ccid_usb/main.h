/* Host-test stand-in for the firmware main.h (test_ccid_usb.c): tick and the
 * one HAL PCD call that ccid_usb.c makes. */
#ifndef MAIN_H
#define MAIN_H
#include <stdint.h>
typedef struct { int unused; } hal_pcd_handle_t;
typedef enum { HAL_OK = 0, HAL_ERROR = 1 } hal_status_t;
uint32_t HAL_GetTick(void);
hal_status_t HAL_PCD_AbortEndpointTransfer(hal_pcd_handle_t *hpcd, uint8_t ep_addr);
#endif
