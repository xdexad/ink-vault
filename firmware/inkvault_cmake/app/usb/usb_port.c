/* See usb_port.h. The PCD handle and USB_DRD_FS_IRQHandler come from the
 * CubeMX2-generated mx_usb_drd_fs.c (HAL_PCD_Init + config, NVIC enabled);
 * the stack only starts the device. */
#include "usb_port.h"

#include "mx_usb_drd_fs.h"

hal_pcd_handle_t *usb_port_pcd(void)
{
  return mx_usb_drd_fs_device_gethandle();
}
