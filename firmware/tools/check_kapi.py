#!/usr/bin/env python3
"""Privilege-split check of a firmware build (app/kernel.h).

Every object file is either kernel (its .data / .bss go to the privileged
.kdata / .kbss sections of the linker script) or application (unprivileged).
An application object may use a symbol of a kernel object only if
  - it is a kernel call listed in app/kapi.h (wrapped: SVC gate), or
  - it is in PURE below: a function that touches no kernel state (runs
    unprivileged without a fault), or read-only data in flash.
Anything else would fault at run time (unprivileged access to kernel RAM or a
privileged peripheral) or bypass the gate, so the build fails.

usage: check_kapi.py <build dir> [<nm>]
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, '..', 'inkvault_cmake')
LD = os.path.join(SRC, 'user_modifiable', 'Device', 'STM32C5A3ZGT6', 'stm32c5a3xg_flash.ld')
KAPI = os.path.join(SRC, 'app', 'kapi.h')

# Kernel functions / data that unprivileged code may use directly (no kernel state).
PURE = {
    'crypto_wipe', 'crypto_equal',                                  # caller's buffers only
    'vault_result_name', 'vault_state_name', 'vlog_result_name', 'entry_type_name', 'audit_result_name',
    'backup_result_name', 'nvm_status_name', 'otp_algo_name', 'otp_algo_parse',
    'rtc_unix_to_datetime', 'rtc_datetime_to_unix',                 # calendar arithmetic
    'settings_full_str', 'settings_seconds_str', 'settings_tz_str', 'settings_pack', 'settings_unpack',
    'settings_pack_ext', 'settings_unpack_ext', 'settings_pack_ext2', 'settings_unpack_ext2', 'settings_defaults',
    'settings_autolock_s', 'settings_idle_s', 'settings_sleep_s',   # const tables (flash)
    'settings_clean_min',
    'settings_guard', 'settings_weaker', 'settings_guard_arg',      # decode two settings words
    'settings_host_text',
    'entry_expiry_days', 'audit_decode', 'backup_words_phrase',
    'sandbox_data', 'sandbox_base', 'mpu_app_ram_start', 'mpu_app_ram_end', 'mpu_kernel_ram_addr',
    'kernel_app_stack_size',                                        # linker symbols only
    'mx_spi1_gethandle',                                            # the address only (CK_SPI1)
    'SystemCoreClock', 'AHBPrescTable', 'APBPrescTable',            # system_stm32c5xx: application data
    'HAL_GetTick', 'HAL_Delay', 'uwTick',
}

# Start-up only: called before kernel_start_app() drops the privilege (app.c app_run, main.c, the
# generated peripheral init and HAL_Init); a call from the unprivileged loop would fault, not leak.
STARTUP = {
    'mx_system_init', 'kernel_init', 'kernel_start_app', 'mpu_init', 'fault_init', 'fault_stack_paint',
    'tamp_init', 'pvd_init', 'power_init', 'power_wake_flags', 'rtc_clock_init', 'vault_init',
    'boot_clear_empty', 'HAL_RCC_GetSYSCLKFreq', 'HAL_RCC_GetHCLKFreq', 'HAL_RCC_CK48_SetKernelClkSource',
    'HAL_CORTEX_NVIC_EnableIRQ', 'HAL_CORTEX_NVIC_SetPriority', 'HAL_CORTEX_NVIC_SetPriorityGrouping',
    'HAL_CORTEX_SYSTICK_Resume', 'HAL_CORTEX_SYSTICK_SetClkSource', 'HAL_CORTEX_SYSTICK_SetFreq',
    'HAL_CORTEX_SYSTICK_Suspend',
}

# The only application objects that run before the switch (privileged start-up).
STARTUP_OBJECTS = ('app/app.c.obj', 'main.c.obj', 'generated/hal/mx_usb_drd_fs.c.obj',
                   'stm32c5xx_drivers/hal/stm32c5xx_hal.c.obj')

# The other direction: application symbols kernel code may use. The kernel runs them
# privileged, so they must not follow pointers or call code held in application RAM.
KERNEL_USES_APP = {
    'console_printf', 'console_puts', 'console_putc', 'console_flush',   # UART ring, fixed buffers
    'console_write',
    'HAL_GetTick', 'HAL_Delay', 'uwTick', 'uwTickFreq', 'uwTickPrio', 'SystemCoreClock', 'AHBPrescTable',
    'APBPrescTable', 'HAL_GetTickFreq', 'HAL_GetTickPrio', 'HAL_InitTick', 'HAL_IncTick',
    'usb_is_configured', 'usb_cdc_connected',                            # flag reads
    'crc32', 'crc32_update',                                             # pure helpers
    'wordlist_get', 'wordlist_get_many', 'wordlist_find', 'wordlist_count',
    'pwgen_password', 'pwgen_words', 'pwgen_uniform', 'pwgen_defaults', 'pwgen_valid',
    'der_ecdsa_sig', 'der_len_size', 'der_put_hdr', 'der_selfsigned_cert',  # DER encoding into caller buffers
    'piv_scan_auth', 'piv_scan_generate', 'piv_scan_get_data', 'piv_scan_put_data',  # pure parsers
    'HAL_GPIO_Init', 'HAL_GPIO_DeInit',                                  # register writes, no state
    'font_8x16',                                                         # const glyphs in flash (kband.c)
    # start-up only (generated init, before the switch)
    'HAL_Init', 'HAL_UpdateCoreClock', 'mx_gpio_default_init', 'mx_usb_drd_fs_device_init',
}

# Kernel calls with a table entry only in development builds (filled by wrapped()).
DEV_ONLY = set()

# Objects that are application code although they live next to kernel code.
APP_OBJECTS = ('system_stm32c5xx.c',)


def kernel_patterns():
    pats = []
    for line in open(LD):
        m = re.match(r'\s*(\*\S+\.obj)\(\.data ', line)
        if m:
            pats.append(m.group(1))
    if not pats:
        sys.exit('check_kapi: no kernel object patterns in the linker script')
    return pats


def glob_match(pat, path):
    rx = '^' + re.escape(pat).replace(r'\*', '.*') + '$'
    return re.match(rx, path) is not None


def wrapped():
    """All kernel call names; also sets DEV_ONLY (names inside the development block)."""
    names, numbers = set(), {}
    block = None
    for line in open(KAPI):
        if line.startswith('#if'):
            block = 'dev' if 'INKVAULT_DEV_COMMANDS' in line else 'other'
        elif line.startswith('#endif'):
            block = None
        m = re.match(r'KAPI\(\s*(\d+),\s*(\w+)', line)
        if m and block == 'dev':
            DEV_ONLY.add(m.group(2))
        if m:
            no, name = int(m.group(1)), m.group(2)
            # One number per call (the sandbox and kernel-thread returns are told apart by their
            # address, not their number, so every number 1..255 is free for calls).
            if no in numbers or not 1 <= no <= 255:
                sys.exit(f'check_kapi: kernel call number {no} ({name}) used twice or out of range')
            if name in names:
                sys.exit(f'check_kapi: {name} listed twice in app/kapi.h')
            numbers[no] = name
            names.add(name)
    return names


def loaded_objects(build):
    """Object files named on LOAD lines of the linker map (paths relative to the build directory);
    an empty set when there is no map, so every object is checked."""
    names = set()
    try:
        with open(os.path.join(build, 'inkvault.map'), encoding='utf-8', errors='replace') as f:
            for line in f:
                if line.startswith('LOAD ') and line.rstrip().endswith('.obj'):
                    names.add(os.path.normpath(line[5:].strip()))
    except OSError:
        pass
    return names


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    build = sys.argv[1]
    nm = sys.argv[2] if len(sys.argv) > 2 else 'arm-none-eabi-nm'
    pats = kernel_patterns()
    objs = []
    for root, _, files in os.walk(os.path.join(build, 'CMakeFiles')):
        for f in files:
            if f.endswith('.obj'):
                objs.append(os.path.join(root, f))
    # Only the objects this link used: a build directory reconfigured with fewer options keeps the
    # objects of the old ones (e.g. app/ccid after CCID=OFF), which would be reported for nothing.
    linked = loaded_objects(build)
    if linked:
        objs = [o for o in objs if os.path.relpath(o, build) in linked]
    defs, undef, is_kernel = {}, {}, {}
    for o in objs:
        rel = o.split('inkvault.dir/')[-1]
        is_kernel[rel] = any(glob_match(p, '*' + rel) or glob_match(p, rel) for p in pats) and \
            not rel.endswith(tuple(a + '.obj' for a in APP_OBJECTS))
        out = subprocess.run([nm, o], capture_output=True, text=True, check=True).stdout
        undef[rel] = set()
        for line in out.splitlines():
            p = line.split()
            if len(p) == 2 and p[0] == 'U':
                undef[rel].add(p[1])
            elif len(p) == 3 and p[1] in 'TDBRCWV':
                defs[p[2]] = rel
    wrap = wrapped()
    demo = False
    cache = os.path.join(build, 'CMakeCache.txt')
    if os.path.exists(cache):
        demo = re.search(r'^INKVAULT_DEMO_BUILD:\w+=(ON|1|TRUE)$', open(cache).read(), re.M) is not None
    bad = []
    for rel, syms in sorted(undef.items()):
        if is_kernel[rel]:
            continue
        for s in sorted(syms):
            k = defs.get(s)
            if k is None or not is_kernel[k]:
                continue
            if demo and s in DEV_ONLY:
                bad.append(f'{rel}: {s} ({k}) has no kernel call in the demo build')
                continue
            if s.startswith('__real_'):
                bad.append(f'{rel}: {s} bypasses the gate')
                continue
            if s in STARTUP and not rel.endswith(STARTUP_OBJECTS):
                bad.append(f'{rel}: {s} ({k}) is a start-up function')
                continue
            if s in wrap or s in PURE or s in STARTUP or s.startswith('__wrap_'):
                continue
            bad.append(f'{rel}: {s} ({k})')
    for rel, syms in sorted(undef.items()):
        if not is_kernel[rel] or rel.endswith('app/kernel.c.obj'):
            continue
        for s in sorted(syms):
            k = defs.get(s)
            if k is None or is_kernel[k] or s in KERNEL_USES_APP:
                continue
            bad.append(f'{rel}: kernel code uses application symbol {s} ({k})')
    nk = sum(1 for v in is_kernel.values() if v)
    if bad:
        print('check_kapi: application code uses kernel symbols outside the gate (app/kapi.h):')
        for b in bad:
            print('  ' + b)
        sys.exit(1)
    print(f'check_kapi: ok ({nk} kernel objects, {len(objs) - nk} application objects, {len(wrap)} kernel calls)')


if __name__ == '__main__':
    main()
