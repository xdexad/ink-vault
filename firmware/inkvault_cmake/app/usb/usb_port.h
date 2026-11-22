/* Glue between the USB stack and the CubeMX2-generated USB init:
 * the PCD handle and the USB interrupt handler. */
#ifndef USB_PORT_H
#define USB_PORT_H

#include "main.h"

/* PCD handle initialised by the generated code (HAL_PCD_Init + config),
 * or NULL if USB is not configured in CubeMX2. */
hal_pcd_handle_t *usb_port_pcd(void);

#endif /* USB_PORT_H */
