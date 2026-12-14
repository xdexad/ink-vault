# InkVault bootloader (firmware/bootloader/): a second executable of the same build, included from
# inkvault_cmake/CMakeLists.txt. -Os, own vector table and linker script, a few HAL2 drivers.
option(INKVAULT_BOOT_RELEASE "release bootloader: trusts only the release key, refuses development images" OFF)
set(IV_BOOT_DIR ${CMAKE_CURRENT_LIST_DIR})
set(IV_HAL ${CMAKE_CURRENT_SOURCE_DIR}/stm32c5xx_drivers/hal)
add_executable(inkvault_boot
  ${IV_BOOT_DIR}/boot_vectors.c ${IV_BOOT_DIR}/boot_main.c ${IV_BOOT_DIR}/boot_flash.c ${IV_BOOT_DIR}/boot_verify.c
  ${IV_BOOT_DIR}/boot_usb.c ${IV_BOOT_DIR}/boot_update.c ${IV_BOOT_DIR}/boot_floor.c
  ${IV_HAL}/stm32c5xx_hal.c ${IV_HAL}/stm32c5xx_hal_rcc.c ${IV_HAL}/stm32c5xx_hal_pcd.c ${IV_HAL}/stm32c5xx_hal_pka.c
  ${IV_HAL}/stm32c5xx_hal_hash.c ${IV_HAL}/stm32c5xx_hal_pwr.c ${IV_HAL}/stm32c5xx_hal_cortex.c ${IV_HAL}/stm32c5xx_usb_drd_core.c
  ${CMAKE_CURRENT_SOURCE_DIR}/user_modifiable/Device/STM32C5A3ZGT6/system_stm32c5xx.c)
set_target_properties(inkvault_boot PROPERTIES SUFFIX ".elf")
target_include_directories(inkvault_boot PRIVATE ${IV_BOOT_DIR} ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/arch/cmsis/CMSIS/Core/Include ${CMAKE_CURRENT_SOURCE_DIR}/generated/hal
  ${CMAKE_CURRENT_SOURCE_DIR}/stm32c5xx_dfp/Include ${IV_HAL} ${CMAKE_CURRENT_SOURCE_DIR}/stm32c5xx_drivers/ll
  ${CMAKE_CURRENT_SOURCE_DIR}/user_modifiable/_debug_GCC_NUCLEO-C5A3ZG)
target_compile_definitions(inkvault_boot PRIVATE STM32C5A3xx _RTE_ USE_EXTERNAL_ENV BOOT_RELEASE=$<IF:$<BOOL:${INKVAULT_BOOT_RELEASE}>,1,0>)
set(INKVAULT_BOOT_VERSION "" CACHE STRING "test builds only: another bootloader version number (self-update tests)")
if(INKVAULT_BOOT_VERSION)
  target_compile_definitions(inkvault_boot PRIVATE BOOT_VERSION=${INKVAULT_BOOT_VERSION}u)
endif()
target_compile_options(inkvault_boot PRIVATE ${CPU_FLAGS} -Os -g -std=gnu11 -Wall -ffunction-sections -fdata-sections
  "SHELL:-include ${CMAKE_CURRENT_SOURCE_DIR}/stm32c5xx_dfp/RTE_Components.h")
target_link_options(inkvault_boot PRIVATE ${CPU_FLAGS} -T${IV_BOOT_DIR}/boot.ld -nostartfiles -Wl,--gc-sections
  -Wl,-Map=inkvault_boot.map --specs=nano.specs --specs=nosys.specs)
set_property(TARGET inkvault_boot APPEND PROPERTY LINK_DEPENDS ${IV_BOOT_DIR}/boot.ld)
