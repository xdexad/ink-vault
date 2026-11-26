# file-format: 1.0.0
cmake_minimum_required(VERSION 3.30)

set(CMAKE_EXPORT_COMPILE_COMMANDS TRUE)
set(CMAKE_C_COMPILER_FORCED TRUE)
set(CMAKE_CXX_COMPILER_FORCED TRUE)

include(cmake/target.cmake)
include(cmake/${TOOLCHAIN_FILE})

project(inkvault)
add_executable(inkvault)
enable_language(C CXX ASM)
include(cmake/files.cmake)
include(cmake/flags.cmake)
include(cmake/components.cmake)

# Stubs to be able to add compiler flag overrides, e.g. -Os
target_sources(${CMAKE_PROJECT_NAME} PRIVATE
  # Add additional source files here
  app/app.c
  app/boot_dfu.c
  app/buttons.c
  app/console.c
  app/display.c
  app/crypto/crypto.c
  app/crypto/crypto_selftest.c
  app/epd_ssd1680.c
  app/gen/pwgen.c
  app/gen/wordlist.c
  app/gen/wordlist_eff.c
  app/gfx/fonts.c
  app/gfx/gfx.c
  app/gfx/ivg/ivg_assets.c
  app/gfx/ivg/ivg_decode.c
  app/gfx/ivg/ivg_fonts.c
  app/leds.c
  app/link/cobs.c
  app/link/link.c
  app/link/link_vault.c
  app/backup/backup.c
  app/otp/base32.c
  app/otp/otp.c
  app/otp/otp_entry.c
  app/ramdisk.c
  app/power.c
  app/rtc_clock.c
  app/settings.c
  app/storage/crc32.c
  app/storage/nvm.c
  app/vault/entries.c
  app/vault/vault.c
  app/vault/vlog.c
  app/ui/ui.c
  app/ui/ui_about.c
  app/ui/ui_anim.c
  app/ui/ui_draw.c
  app/ui/ui_gen.c
  app/ui/ui_link.c
  app/ui/ui_words.c
  app/ui/ui_backup.c
  app/ui/ui_menu.c
  app/ui/ui_pin.c
  app/ui/ui_settings.c
  app/ui/ui_vault.c
  app/usb/usb_cdc.c
  app/usb/usb_core.c
  app/usb/usb_desc.c
  app/usb/usb_kbd.c
  app/usb/usb_keymap.c
  app/usb/usb_msc.c
  app/usb/usb_port.c
)

target_include_directories(${CMAKE_PROJECT_NAME} PUBLIC
  # Add additional include directories here
  app
  app/gfx
  app/gfx/ivg
  app/usb
  app/link
  app/crypto
  app/storage
  app/vault
  app/backup
  app/otp
  app/gen
  app/ui
)

target_compile_definitions(${CMAKE_PROJECT_NAME} PUBLIC
  # Add additional defined symbols here
  # 1 = development: firmware can reboot into the ROM USB DFU bootloader
  # ('dfu enter', link command ENTER_DFU, tools/build_flash.sh flash-usb).
  INKVAULT_DFU_ENTRY=1
)

target_compile_options(${CMAKE_PROJECT_NAME} PUBLIC
  # Add additional compiler flags here
)

# The generated presets build everything with -O0; the diceware lookup
# decodes the whole wordlist per word (constant time) and needs -O2.
set_source_files_properties(app/gen/wordlist.c app/gen/pwgen.c PROPERTIES COMPILE_OPTIONS "-O2")

target_link_options(${CMAKE_PROJECT_NAME} PUBLIC
  # Add additional linker flags here
)

target_link_directories(${CMAKE_PROJECT_NAME} PUBLIC
  # Add additional linker search directories here
)

target_link_libraries(${CMAKE_PROJECT_NAME} PUBLIC
  # Add additional linker libraries here
)
