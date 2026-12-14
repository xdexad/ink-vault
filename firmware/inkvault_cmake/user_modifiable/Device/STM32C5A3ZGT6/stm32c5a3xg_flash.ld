/**
******************************************************************************
* @file    stm32c5a3xg_flash.ld
* @brief   Linker File
******************************************************************************
* @attention
*
* Copyright (c) 2026 STMicroelectronics.
* All rights reserved.
*
* This software is licensed under terms that can be found in the LICENSE file
* in the root directory of this software component.
* If no LICENSE file comes with this software, it is provided AS-IS.
*
******************************************************************************
*/

/* Entry Point */
ENTRY(Reset_Handler)

HEAP_SIZE = 0x200;
STACK_SIZE = 0x2000;   /* InkVault: 8 KB (crypto, vault, console); was 0x400 */
APP_STACK_SIZE = 0x2000; /* InkVault: stack of the unprivileged main loop (PSP) */


MEMORY
{
  /* Flash bank 1 after the bootloader (32 KB) and the manifest page (8 KB): the application slot,
   * 472 KB up to the vault in bank 2 (firmware/bootloader/boot_image.h). */
  ROM (rx) : org = 0x800A000, len = 0x76000
  /* SRAM1: kernel data and stack (privileged), then the application's data,
   * heap and stack (unprivileged). SRAM2: secrets only, erased in hardware by a
   * tamper detection and blocked until the flag is cleared: the application's
   * (.sram2_app) first, then the kernel's (.sram2). The application part of
   * SRAM1 and of SRAM2 is one contiguous MPU region (app/mpu.h). */
  RAM (xrw) : org = 0x20000000, len = 0x20000
  RAM2 (xrw) : org = 0x20020000, len = 0x20000
}

SECTIONS
{
  .vectors :
  {
    . = ALIGN(8);
    KEEP(*(.vectors));
    . = ALIGN(8);
  } > ROM

  .text :
  {
    . = ALIGN(8);
    *(.text);
    *(.text*);
    *(.glue_7);
    *(.glue_7t);
    *(.eh_frame);
    KEEP (*(.init));
    KEEP (*(.fini));
    . = ALIGN(8);
    _etext = .;
  } > ROM

  .rodata :
  {
    . = ALIGN(8);
    *(.rodata);
    *(.rodata*);
    . = ALIGN(8);
  } > ROM

  .ARM.extab (READONLY) :
  {
    . = ALIGN(8);
    *(.ARM.extab* .gnu.linkonce.armextab.*)
    . = ALIGN(8);
  } > ROM

  .ARM (READONLY) :
  {
    . = ALIGN(8);
    __exidx_start = .;
    *(.ARM.exidx*);
    __exidx_end = .;
    . = ALIGN(8);
  } > ROM

  .preinit_array (READONLY) :
  {
    . = ALIGN(8);
    PROVIDE_HIDDEN (__preinit_array_start = .);
    KEEP (*(.preinit_array*));
    PROVIDE_HIDDEN (__preinit_array_end = .);
    . = ALIGN(8);
  } > ROM

  .init_array (READONLY) :
  {
    . = ALIGN(8);
    PROVIDE_HIDDEN (__init_array_start = .);
    KEEP (*(SORT(.init_array.*)));
    KEEP (*(.init_array*));
    PROVIDE_HIDDEN (__init_array_end = .);
    . = ALIGN(8);
  } > ROM

  .fini_array (READONLY) :
  {
    . = ALIGN(8);
    PROVIDE_HIDDEN (__fini_array_start = .);
    KEEP (*(SORT(.fini_array.*)));
    KEEP (*(.fini_array*));
    PROVIDE_HIDDEN (__fini_array_end = .);
    . = ALIGN(8);
  } > ROM

  .copy.table (READONLY) :
  {
    . = ALIGN(8);
    __copy_table_start__ = .;
    LONG(LOADADDR(.data));
    LONG (ADDR(.data));
    LONG (SIZEOF(.data) / 4);
    LONG(LOADADDR(.kdata));
    LONG (ADDR(.kdata));
    LONG (SIZEOF(.kdata) / 4);
    __copy_table_end__ = .;
  } > ROM

  .zero.table (READONLY) :
  {
    . = ALIGN(8);
    __zero_table_start__ = .;
    LONG (ADDR(.bss));
    LONG (SIZEOF(.bss) / 4);
    LONG (ADDR(.kbss));
    LONG (SIZEOF(.kbss) / 4);
    __zero_table_end__ = .;
  } > ROM

  /* Kernel (privileged) data and stack: the objects below only (app/kernel.h).
   * These statements come before .data / .bss, so the objects match here first. */
  .kdata :
  {
    . = ALIGN(8);
    __kdata_start__ = .;
    *app/vault/vault.c.obj(.data .data.*)
    *app/vault/entries.c.obj(.data .data.*)
    *app/vault/pwcheck.c.obj(.data .data.*)
    *app/vault/vlog.c.obj(.data .data.*)
    *app/vault/audit.c.obj(.data .data.*)
    *app/storage/nvm.c.obj(.data .data.*)
    *app/crypto/*.obj(.data .data.*)
    *app/link/link_secure.c.obj(.data .data.*)
    *app/link/link_pairs.c.obj(.data .data.*)
    *app/backup/backup.c.obj(.data .data.*)
    *app/otp/otp.c.obj(.data .data.*)
    *app/otp/otp_entry.c.obj(.data .data.*)
    *app/tamp.c.obj(.data .data.*)
    *app/fault.c.obj(.data .data.*)
    *app/pvd.c.obj(.data .data.*)
    *app/power.c.obj(.data .data.*)
    *app/mpu.c.obj(.data .data.*)
    *app/sandbox.c.obj(.data .data.*)
    *app/kernel.c.obj(.data .data.*)
    *app/kconfirm.c.obj(.data .data.*)
    *app/kband.c.obj(.data .data.*)
    *app/epd_ssd1680.c.obj(.data .data.*)
    *app/kio.c.obj(.data .data.*)
    *app/bootupd.c.obj(.data .data.*)
    *app/kconfirm_text.c.obj(.data .data.*)
    *app/boot_dfu.c.obj(.data .data.*)
    *app/rtc_clock.c.obj(.data .data.*)
    *app/settings.c.obj(.data .data.*)
    *app/ccid/piv.c.obj(.data .data.*)
    *app/ccid/piv_port_fw.c.obj(.data .data.*)
    *app/fido/fido_auth.c.obj(.data .data.*)
    *app/fido/cbor.c.obj(.data .data.*)
    *generated/hal/mx_pka.c.obj(.data .data.*)
    *generated/hal/mx_hash.c.obj(.data .data.*)
    *generated/hal/mx_aes.c.obj(.data .data.*)
    *generated/hal/mx_saes.c.obj(.data .data.*)
    *generated/hal/mx_rng.c.obj(.data .data.*)
    *generated/hal/mx_rtc.c.obj(.data .data.*)
    *generated/hal/mx_rcc.c.obj(.data .data.*)
    *generated/hal/mx_cortex_*.obj(.data .data.*)
    *generated/hal/mx_icache.c.obj(.data .data.*)
    *generated/hal/mx_system.c.obj(.data .data.*)
    *generated/hal/mx_spi1.c.obj(.data .data.*)
    *generated/hal/mx_usart2.c.obj(.data .data.*)
    *stm32c5xx_hal_pka.c.obj(.data .data.*)
    *stm32c5xx_hal_hash.c.obj(.data .data.*)
    *stm32c5xx_hal_aes.c.obj(.data .data.*)
    *stm32c5xx_hal_rng.c.obj(.data .data.*)
    *stm32c5xx_hal_rtc.c.obj(.data .data.*)
    *stm32c5xx_hal_rcc.c.obj(.data .data.*)
    *stm32c5xx_hal_pwr.c.obj(.data .data.*)
    *stm32c5xx_hal_flash_itf.c.obj(.data .data.*)
    *stm32c5xx_hal_cortex.c.obj(.data .data.*)
    *stm32c5xx_hal_icache.c.obj(.data .data.*)
    *stm32c5xx_hal_spi.c.obj(.data .data.*)
    *stm32c5xx_hal_dma.c.obj(.data .data.*)
    *stm32c5xx_hal_q.c.obj(.data .data.*)
    *stm32c5xx_hal_uart.c.obj(.data .data.*)
    . = ALIGN(8);
    __kdata_end__ = .;
  } > RAM AT> ROM

  .kbss (NOLOAD) :
  {
    . = ALIGN(8);
    __kbss_start__ = .;
    *app/vault/vault.c.obj(.bss .bss.* COMMON)
    *app/vault/entries.c.obj(.bss .bss.* COMMON)
    *app/vault/pwcheck.c.obj(.bss .bss.* COMMON)
    *app/vault/vlog.c.obj(.bss .bss.* COMMON)
    *app/vault/audit.c.obj(.bss .bss.* COMMON)
    *app/storage/nvm.c.obj(.bss .bss.* COMMON)
    *app/crypto/*.obj(.bss .bss.* COMMON)
    *app/link/link_secure.c.obj(.bss .bss.* COMMON)
    *app/link/link_pairs.c.obj(.bss .bss.* COMMON)
    *app/backup/backup.c.obj(.bss .bss.* COMMON)
    *app/otp/otp.c.obj(.bss .bss.* COMMON)
    *app/otp/otp_entry.c.obj(.bss .bss.* COMMON)
    *app/tamp.c.obj(.bss .bss.* COMMON)
    *app/fault.c.obj(.bss .bss.* COMMON)
    *app/pvd.c.obj(.bss .bss.* COMMON)
    *app/power.c.obj(.bss .bss.* COMMON)
    *app/mpu.c.obj(.bss .bss.* COMMON)
    *app/sandbox.c.obj(.bss .bss.* COMMON)
    *app/kernel.c.obj(.bss .bss.* COMMON)
    *app/kconfirm.c.obj(.bss .bss.* COMMON)
    *app/kband.c.obj(.bss .bss.* COMMON)
    *app/epd_ssd1680.c.obj(.bss .bss.* COMMON)
    *app/kio.c.obj(.bss .bss.* COMMON)
    *app/bootupd.c.obj(.bss .bss.* COMMON)
    *app/kconfirm_text.c.obj(.bss .bss.* COMMON)
    *app/boot_dfu.c.obj(.bss .bss.* COMMON)
    *app/rtc_clock.c.obj(.bss .bss.* COMMON)
    *app/settings.c.obj(.bss .bss.* COMMON)
    *app/ccid/piv.c.obj(.bss .bss.* COMMON)
    *app/ccid/piv_port_fw.c.obj(.bss .bss.* COMMON)
    *app/fido/fido_auth.c.obj(.bss .bss.* COMMON)
    *app/fido/cbor.c.obj(.bss .bss.* COMMON)
    *generated/hal/mx_pka.c.obj(.bss .bss.* COMMON)
    *generated/hal/mx_hash.c.obj(.bss .bss.* COMMON)
    *generated/hal/mx_aes.c.obj(.bss .bss.* COMMON)
    *generated/hal/mx_saes.c.obj(.bss .bss.* COMMON)
    *generated/hal/mx_rng.c.obj(.bss .bss.* COMMON)
    *generated/hal/mx_rtc.c.obj(.bss .bss.* COMMON)
    *generated/hal/mx_rcc.c.obj(.bss .bss.* COMMON)
    *generated/hal/mx_cortex_*.obj(.bss .bss.* COMMON)
    *generated/hal/mx_icache.c.obj(.bss .bss.* COMMON)
    *generated/hal/mx_system.c.obj(.bss .bss.* COMMON)
    *generated/hal/mx_spi1.c.obj(.bss .bss.* COMMON)
    *generated/hal/mx_usart2.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_pka.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_hash.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_aes.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_rng.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_rtc.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_rcc.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_pwr.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_flash_itf.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_cortex.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_icache.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_spi.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_dma.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_q.c.obj(.bss .bss.* COMMON)
    *stm32c5xx_hal_uart.c.obj(.bss .bss.* COMMON)
    . = ALIGN(8);
    __kbss_end__ = .;
  } > RAM

  .stack (NOLOAD) :
  {
    . = ALIGN(8);
    __StackLimit = .;
    . += STACK_SIZE;
    . = ALIGN(8);
    __StackTop = .;
    _estack = .;
    __stack = .;
  } > RAM

  /* Application RAM (unprivileged) starts here; the sandbox arena comes first. */
  .app_arena (NOLOAD) :
  {
    . = ALIGN(32);
    __app_ram_start__ = .;
    KEEP(*(.sandbox_arena))
    . = ALIGN(32);
  } > RAM

  .data :
  {
    . = ALIGN(8);
    _sidata = LOADADDR(.data);
    __data_start__ = .;
    _sdata = .;
    *(.data);
    *(.data*);
    . = ALIGN(8);
    _edata = .;
  } > RAM AT> ROM

  .bss :
  {
    . = ALIGN(8);
    _sbss = .;
    __bss_start__ = _sbss;
    *(.bss);
    *(.bss*);
    *(COMMON);
    . = ALIGN(8);
    _ebss = .;
    __bss_end__ = _ebss;
  } > RAM

  .heap (NOLOAD) :
  {
    . = ALIGN(8);
    __end__ = .;
    PROVIDE (end = .);
    _heap_start = .;
    . += HEAP_SIZE;
    . = ALIGN(8);
    _heap_end = .;
    __HeapLimit = .;
  } > RAM

  .app_stack (NOLOAD) :
  {
    . = ALIGN(8);
    __app_stack_limit__ = .;
    . += APP_STACK_SIZE;
    . = ALIGN(8);
    __app_stack_top__ = .;
  } > RAM

  .sram2_app (NOLOAD) :
  {
    . = ALIGN(8);
    __sram2_start__ = .;
    *(.sram2_app);
    *(.sram2_app*);
    . = ALIGN(32);
    __sram2_app_end__ = .;
  } > RAM2

  .sram2 (NOLOAD) :
  {
    . = ALIGN(32);
    __ksram2_start__ = .;
    *(.sram2);
    *(.sram2*);
    . = ALIGN(8);
    __sram2_end__ = .;
  } > RAM2

  /DISCARD/ :
  {
    libc.a ( * )
    libm.a ( * )
    libgcc.a ( * )
  }

  .ARM.attributes 0 :
  {
    *(.ARM.attributes)
  }
}

/* InkVault privilege split: the MPU region bounds (app/mpu.c) need 32-byte alignment. */
ASSERT((__app_ram_start__ & 31) == 0, "__app_ram_start__ not 32-byte aligned")
ASSERT((__sram2_app_end__ & 31) == 0, "__sram2_app_end__ not 32-byte aligned")
ASSERT((__ksram2_start__ & 31) == 0, "__ksram2_start__ not 32-byte aligned")
ASSERT(__kdata_start__ == ORIGIN(RAM), "kernel data must start SRAM1")
