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
  app/crypto/devfp.c
  app/crypto/devproof.c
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
  app/link/host_page.c
  app/link/link_fill.c
  app/link/fill_policy.c
  app/link/put_scan.c
  app/vault/autotype.c
  app/link/link_secure.c
  app/link/link_pairs.c
  app/crypto/ecc_p256.c
  app/backup/backup.c
  app/otp/base32.c
  app/otp/otp.c
  app/otp/otp_entry.c
  app/vdrive.c
  app/power.c
  app/idle.c
  app/fault.c
  app/mpu.c
  app/sandbox.c
  app/kernel.c
  app/kconfirm.c
  app/kconfirm_text.c
  app/kband.c
  app/kio.c
  app/bootupd.c
  app/pvd.c
  app/tamp.c
  app/console/cmd_device.c
  app/console/cmd_vault.c
  app/console/cmd_link.c
  app/rtc_clock.c
  app/settings.c
  app/storage/crc32.c
  app/storage/nvm.c
  app/vault/entries.c
  app/vault/pwcheck.c
  app/vault/pwscan.c
  app/vault/vault.c
  app/vault/vlog.c
  app/vault/audit.c
  app/ui/ui.c
  app/ui/ui_about.c
  app/ui/ui_drive.c
  app/ui/ui_hostpage.c
  app/ui/ui_peek.c
  app/ui/ui_vix.c
  app/ui/ui_focus.c
  app/ui/ui_anim.c
  app/ui/ui_draw.c
  app/ui/ui_gen.c
  app/ui/ui_history.c
  app/ui/ui_pairs.c
  app/ui/ui_pwcheck.c
  app/ui/ui_link.c
  app/ui/ui_words.c
  app/ui/ui_backup.c
  app/ui/ui_menu.c
  app/ui/ui_pin.c
  app/ui/ui_settings.c
  app/ui/ui_vault.c
  app/ui/list_sort.c
  app/ui/fp_art.c
  app/ui/ui_qr.c
  app/third_party/qrcodegen/qrcodegen.c
  app/usb/usb_cdc.c
  app/usb/usb_core.c
  app/usb/usb_desc.c
  app/usb/usb_kbd.c
  app/usb/usb_keymap.c
  app/usb/usb_msc.c
  app/usb/usb_port.c
)

target_include_directories(${CMAKE_PROJECT_NAME} PUBLIC
  ${CMAKE_BINARY_DIR}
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
  app/console
  app/third_party/qrcodegen
)
# Nayuki qrcodegen (MIT, unmodified upstream file): its internal asserts are off in the firmware
set_source_files_properties(app/third_party/qrcodegen/qrcodegen.c PROPERTIES COMPILE_DEFINITIONS NDEBUG)

# Demo / release build: no USB debug console, no
# development commands on the ST-LINK UART console, GET_INFO name "InkVault demo".
# tools/build_flash.sh: DEMO=1 builds it in build/demo_GCC_NUCLEO-C5A3ZG.
option(INKVAULT_DEMO_BUILD "demo/release build without development consoles" OFF)
# Pairing + encrypted link (PAIR_COMMIT / PAIR_REVEAL / PAIR_RESUME / SECURE); on by default (INKVAULT_SECURE_LINK below).
# Build stamp for `info` / GET_INFO checks (tests, operator): git commit + "-dirty", configure time.
# Written to the build dir only when it changes, so only app.c recompiles.
execute_process(COMMAND git rev-parse --short=7 HEAD WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
                OUTPUT_VARIABLE IV_GIT OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
execute_process(COMMAND git status --porcelain --untracked-files=no -- . WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
                OUTPUT_VARIABLE IV_GIT_DIRTY OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
if(NOT IV_GIT)
  set(IV_GIT "unknown")
endif()
if(IV_GIT_DIRTY)
  set(IV_GIT "${IV_GIT}-dirty")
endif()
string(TIMESTAMP IV_BUILD_TIME "%Y-%m-%d %H:%M" UTC)
file(WRITE ${CMAKE_BINARY_DIR}/build_info.h.tmp
     "#define INKVAULT_GIT \"${IV_GIT}\"\n#define INKVAULT_BUILD_TIME \"${IV_BUILD_TIME} UTC\"\n")
configure_file(${CMAKE_BINARY_DIR}/build_info.h.tmp ${CMAKE_BINARY_DIR}/build_info.h COPYONLY)

option(INKVAULT_SECURE_LINK "link pairing (v4), paired computers (v5) and SECURE channel" ON)
option(INKVAULT_FLOW_GRANT "sign-in flow grant (FILL_STEP)" OFF)
option(INKVAULT_AUDIT "audit log of fills (AUDIT_READ, history screen)" ON)
option(INKVAULT_NEW_PASSWORD "change password: generated new_password, confirmed on the device" OFF)
# USB smart-card reader mode: CCID interface on EP 7 + PIV applet (app/ccid/); off by default.
option(INKVAULT_CCID "USB smart-card reader (CCID + PIV, slots 9A 9C 9D, P-256 / P-384)" OFF)
if(INKVAULT_CCID)
  target_sources(${CMAKE_PROJECT_NAME} PRIVATE
    app/ccid/ccid.c app/ccid/ccid_usb.c app/ccid/piv.c app/ccid/piv_der.c app/ccid/piv_scan.c app/ccid/piv_port_fw.c
    app/crypto/ecc_p384.c)
  target_include_directories(${CMAKE_PROJECT_NAME} PRIVATE app/ccid)
endif()
# FIDO2 security key (passkeys): CTAPHID interface (EP 7, or EP 5 with CCID and no console) + the kernel's
# CTAP2 authenticator (app/fido/); off by default.
option(INKVAULT_FIDO "FIDO2 / CTAP2 security key over USB HID (passkeys, ES256 on the PKA)" OFF)
if(INKVAULT_FIDO)
  target_sources(${CMAKE_PROJECT_NAME} PRIVATE app/fido/fido_auth.c app/fido/cbor.c app/fido/fido_hid.c)
  target_include_directories(${CMAKE_PROJECT_NAME} PRIVATE app/fido)
endif()
# Games in the unlocked main menu (app/games/), just for fun; off by default.
option(INKVAULT_GAMES "Games in the main menu: falling blocks, firewall shooter, defrag, worm, packer (nothing stored)" OFF)
if(INKVAULT_GAMES)
  target_sources(${CMAKE_PROJECT_NAME} PRIVATE app/games/stack.c app/games/stack_logic.c
    app/games/games.c app/games/firewall.c app/games/firewall_logic.c app/games/defrag.c app/games/defrag_logic.c
    app/games/worm.c app/games/worm_logic.c app/games/packer.c app/games/packer_logic.c)
  target_include_directories(${CMAKE_PROJECT_NAME} PRIVATE app/games)
endif()
if(INKVAULT_DEMO_BUILD)
  set(INKVAULT_DEV 0)
else()
  set(INKVAULT_DEV 1)
endif()

target_compile_definitions(${CMAKE_PROJECT_NAME} PUBLIC
  # Add additional defined symbols here
  # 1 = firmware can reboot into the ROM USB DFU bootloader ('dfu enter' on the UART
  # console in development builds; link command ENTER_DFU after "UPDATE FIRMWARE?"
  # is allowed on the device; tools/build_flash.sh flash-usb).
  INKVAULT_DFU_ENTRY=1
  INKVAULT_DEMO_BUILD=$<IF:$<BOOL:${INKVAULT_DEMO_BUILD}>,1,0>
  INKVAULT_USB_CONSOLE=${INKVAULT_DEV}
  INKVAULT_DEV_COMMANDS=${INKVAULT_DEV}
  INKVAULT_SECURE_LINK=$<IF:$<BOOL:${INKVAULT_SECURE_LINK}>,1,0>
  INKVAULT_FLOW_GRANT=$<IF:$<BOOL:${INKVAULT_FLOW_GRANT}>,1,0>
  INKVAULT_AUDIT=$<IF:$<BOOL:${INKVAULT_AUDIT}>,1,0>
  INKVAULT_NEW_PASSWORD=$<IF:$<BOOL:${INKVAULT_NEW_PASSWORD}>,1,0>
  INKVAULT_CCID=$<IF:$<BOOL:${INKVAULT_CCID}>,1,0>
  INKVAULT_FIDO=$<IF:$<BOOL:${INKVAULT_FIDO}>,1,0>
  INKVAULT_GAMES=$<IF:$<BOOL:${INKVAULT_GAMES}>,1,0>
)

target_compile_options(${CMAKE_PROJECT_NAME} PUBLIC
  # Add additional compiler flags here
)

# The generated presets build everything with -O0; the diceware lookup
# decodes the whole wordlist per word (constant time) and needs -O2.
set_source_files_properties(app/gen/wordlist.c app/gen/pwgen.c PROPERTIES COMPILE_OPTIONS "-O2")
# Drawing into the frame buffers is per pixel; -O2 makes a frame several times faster.
set_source_files_properties(app/gfx/gfx.c app/gfx/fonts.c app/gfx/ivg/ivg_decode.c app/ui/ui_draw.c
                            PROPERTIES COMPILE_OPTIONS "-O2")
# ST's HAL/LL drivers are about a quarter of the code at -O0; -Os keeps the firmware well inside
# its 472 KB slot. The sources come in through an INTERFACE library, so mark them here.
file(GLOB_RECURSE IV_ST_DRIVER_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/stm32c5xx_drivers/*.c)
set_source_files_properties(${IV_ST_DRIVER_SOURCES} PROPERTIES COMPILE_OPTIONS "-Os")
# The screens, the development console and the games hold no secrets and are not timing critical:
# -Os as well. Crypto, the vault, the kernel and the link stay at the preset's level.
file(GLOB IV_SIZE_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/app/ui/*.c ${CMAKE_CURRENT_SOURCE_DIR}/app/console/*.c
     ${CMAKE_CURRENT_SOURCE_DIR}/app/games/*.c)
list(REMOVE_ITEM IV_SIZE_SOURCES ${CMAKE_CURRENT_SOURCE_DIR}/app/ui/ui_draw.c)
set_source_files_properties(${IV_SIZE_SOURCES} PROPERTIES COMPILE_OPTIONS "-Os")

target_link_options(${CMAKE_PROJECT_NAME} PUBLIC
  # Add additional linker flags here
)
# Privilege split (app/kernel.h): every kernel call listed in app/kapi.h is wrapped, so
# unprivileged callers reach it through the SVC veneer __wrap_<name> (app/kernel.c).
file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/app/kapi.h IV_KAPI_LINES REGEX "^KAPI\\(")
foreach(line IN LISTS IV_KAPI_LINES)
  string(REGEX REPLACE "^KAPI\\( *[0-9]+, *([A-Za-z0-9_]+).*" "\\1" name "${line}")
  target_link_options(${CMAKE_PROJECT_NAME} PUBLIC "-Wl,--wrap=${name}")
endforeach()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/app/kapi.h)
# Signed-firmware bootloader (second executable, firmware/bootloader/).
include(${CMAKE_CURRENT_SOURCE_DIR}/../bootloader/bootloader.cmake)

target_link_directories(${CMAKE_PROJECT_NAME} PUBLIC
  # Add additional linker search directories here
)

target_link_libraries(${CMAKE_PROJECT_NAME} PUBLIC
  # Add additional linker libraries here
)
