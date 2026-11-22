/* See usb_port.h. CubeMX2 does not generate IRQ handlers in this project,
 * so the USB vector is defined here. */
#include "usb_port.h"

/* TODO(after CubeMX2 regeneration): return the generated handle, e.g.
 * mx_usb_drd_fs_pcd_gethandle(), and include its header. */
extern hal_pcd_handle_t *usb_port_generated_handle(void);

hal_pcd_handle_t *usb_port_pcd(void)
{
  return usb_port_generated_handle();
}

void USB_DRD_FS_IRQHandler(void)
{
  hal_pcd_handle_t *h = usb_port_pcd();
  if (h != NULL) {
    HAL_PCD_IRQHandler(h);
  }
}
