/* InkVault bootloader: 32 KB at the start of flash bank 1, RAM in SRAM1 only (SRAM2 is left alone). */
ENTRY(Reset_Handler)

MEMORY
{
  ROM (rx)  : org = 0x08000000, len = 0x6000   /* 0x08006000: version floor page (boot_floor.c) */
  RAM (xrw) : org = 0x20000000, len = 0x10000
}

_estack = ORIGIN(RAM) + LENGTH(RAM);

SECTIONS
{
  .vectors : { KEEP(*(.vectors)) } > ROM
  .boot_info 0x08000200 : { KEEP(*(.boot_info)) } > ROM
  .text : { . = ALIGN(8); *(.text*) *(.rodata*) . = ALIGN(8); } > ROM
  .ARM.exidx : { *(.ARM.exidx*) } > ROM
  _sidata = LOADADDR(.data);
  .data : { . = ALIGN(4); _sdata = .; *(.data*) . = ALIGN(4); _edata = .; } > RAM AT> ROM
  .bss (NOLOAD) : { . = ALIGN(4); _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; } > RAM
  /DISCARD/ : { *(.ARM.attributes) *(.comment) }
}
