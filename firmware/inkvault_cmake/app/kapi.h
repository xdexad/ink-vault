/* The kernel calls: every privileged function the unprivileged application may
 * call, its number (the SVC immediate), the number of 32-bit argument slots
 * (AAPCS: r0-r3, then the stack; a 64-bit argument takes an aligned pair) and
 * the checks the kernel makes before the call (kernel.c):
 *   K_R / K_W (slot, bytes)          the range must be readable / writable by
 *                                    unprivileged code
 *   K_RL / K_WL (slot, len slot, add) bytes = value of the length slot + add
 *   K_RO / K_WO ...                  the same, NULL allowed
 *   K_STR / K_STRO (slot)            a NUL-terminated string (NULL allowed)
 *   K_CUST (n)                       custom check n (kernel.c: entry ids,
 *                                    nested pointers, handles, callbacks)
 * Any failed check is a fault (the trap wipes SRAM and resets, fault.h).
 *
 * The build wraps each name (-Wl,--wrap, CMakeLists.txt reads this file): a
 * call from unprivileged code goes through the veneer __wrap_<name> and an
 * SVC; privileged callers (start-up, interrupts, the kernel itself) call the
 * function directly. Functions of kernel objects that touch no kernel state
 * (crypto_wipe, crypto_equal, the *_name lookups, date conversion, settings
 * packing, sandbox_data) are plain calls and not listed.
 *
 * One line per call: KAPI(number, name, slots, check, check, ...). Numbers are
 * 1..250, never reused within a build (0x5B and 0x5C are the sandbox and
 * kernel returns and are never listed). */

/* vault state and PIN */
KAPI(1,  vault_state,               0)
KAPI(2,  vault_attempts_left,       0)
KAPI(3,  vault_state_seq,           0)
KAPI(4,  vault_create,              1, K_STR(0))
KAPI(5,  vault_unlock,              1, K_STR(0))
KAPI(6,  vault_lock,                0)
KAPI(7,  vault_change_pin,          1, K_STR(0))
KAPI(8,  vault_key,                 0)           /* compared with NULL only: kernel RAM is not readable */
KAPI(109, vault_key_id,             1, K_W(0, 4))
KAPI(9,  vault_settings,            0)
KAPI(10, vault_settings_ext,        0)
KAPI(11, vault_save_settings2,      2)

/* record log and entries: entry ids only, smart-card key records only by title */
KAPI(12, vlog_exists,               3, K_WO(1, 1), K_WO(2, 2))
KAPI(13, vlog_next,                 1)
KAPI(14, vlog_delete,               1, K_CUST(CK_ENTRY_ID))
KAPI(15, vlog_get_stats,            1, K_W(0, sizeof(vlog_stats_t)))
KAPI(16, entry_field,               5, K_CUST(CK_ENTRY_READ), K_WL(2, 3, 0), K_W(4, 2))
KAPI(17, entry_fields,              3, K_CUST(CK_ENTRY_FIELDS))
KAPI(18, entry_summary,             5, K_CUST(CK_ENTRY_ID), K_W(1, 4), K_WLO(2, 3, 0), K_WO(4, 2))
KAPI(19, entry_update,              4, K_CUST(CK_ENTRY_WRITE))
KAPI(20, entry_write,               4, K_CUST(CK_ENTRY_WRITE))
KAPI(179, entry_append,             4, K_CUST(CK_ENTRY_ID), K_RL(2, 3, 0))   /* long notes (link v6) */
KAPI(21, audit_add,                10, K_STRO(3), K_STRO(4), K_RLO(5, 6, 0), K_STRO(9))
KAPI(22, audit_get,                 2, K_W(1, sizeof(audit_rec_t)))
KAPI(23, audit_last,                0)
KAPI(24, audit_raw,                 3, K_WL(1, 2, 0))
KAPI(25, otp_entry_has_totp,        2, K_CUST(CK_ENTRY_ID), K_WO(1, sizeof(otp_entry_info_t)))
KAPI(26, otp_entry_code,            6, K_CUST(CK_ENTRY_ID), K_W(4, 4), K_WO(5, sizeof(otp_entry_info_t)))
KAPI(173, pwcheck_entry,            2, K_CUST(CK_ENTRY_ID), K_W(1, sizeof(pwcheck_info_t)))
KAPI(174, pwcheck_same,             2, K_CUST(CK_ENTRY_PAIR))

/* crypto engines */
KAPI(27, crypto_random,             2, K_WL(0, 1, 0))
KAPI(28, crypto_sha256,             3, K_RL(0, 1, 0), K_W(2, CRYPTO_SHA256_LEN))

/* clock, power, supply */
KAPI(29, rtc_clock_get_unix,        2, K_WO(0, 4), K_WO(1, 2))
KAPI(30, rtc_clock_is_set,          0)
KAPI(175, rtc_clock_set_app,        1)           /* the raw setter is development-only (below) */
KAPI(32, rtc_clock_wakeup_after,    1)
KAPI(33, power_note_activity,       0)
KAPI(34, power_idle_ms,             0)
KAPI(35, power_woke_from_standby,   0)
KAPI(36, power_enter_standby,       0)
KAPI(211, power_stop_ms,            3, K_WO(2, 1))
KAPI(37, pvd_poll,                  0)
KAPI(38, pvd_low,                   0)

/* owner confirmations seen by the kernel (kconfirm.h) */
KAPI(176, kconfirm_arm,             2)
KAPI(177, kconfirm_cancel,          0)
KAPI(178, kconfirm_status,          0)

/* backup */
KAPI(39, backup_abort,              0)
KAPI(40, backup_device_has_key,     0)
KAPI(41, backup_entry_count,        0)
KAPI(42, backup_export_begin,       2, K_W(1, BACKUP_HDR_LEN))
KAPI(43, backup_export_next,        4, K_W(1, BACKUP_REC_MAX), K_W(2, 2), K_W(3, 1))
KAPI(44, backup_kdf_abort,          0)
KAPI(45, backup_kdf_percent,        0)
KAPI(46, backup_kdf_step,           1)
KAPI(47, backup_key_exists,         0)
KAPI(48, backup_key_store,          0)
KAPI(49, backup_restore_begin,      3, K_RL(0, 1, 0), K_WO(2, sizeof(backup_info_t)))
KAPI(50, backup_restore_check_key,  0)
KAPI(51, backup_restore_has_key,    0)
KAPI(52, backup_restore_kdf_start,  1, K_R(0, 2u * BACKUP_WORDS))
KAPI(53, backup_restore_record,     6, K_RL(2, 3, 0), K_WO(4, 1), K_WO(5, 2))
KAPI(54, backup_restore_use_stored_key, 0)
KAPI(55, backup_setup_start,        1, K_R(0, 2u * BACKUP_WORDS))
KAPI(56, backup_words_new,          1, K_W(0, 2u * BACKUP_WORDS))
KAPI(57, backup_export_active,      0)
KAPI(58, backup_restore_active,     0)

/* firmware update */
KAPI(59, boot_dfu_possible,         0)
KAPI(60, boot_enter_dfu,            0)
KAPI(61, boot_get_info,             1, K_W(0, sizeof(boot_info_t)))
KAPI(180, boot_enter_rom,            0)
KAPI(181, boot_signed_info,          1, K_W(0, sizeof(boot_signed_t)))
KAPI(182, boot_rom_possible,         0)

/* paired computers and the encrypted link */
KAPI(62, link_pairs_forget,         0)
KAPI(63, link_pairs_list,           1, K_W(0, sizeof(link_pair_info_t) * LINK_PAIRS_MAX))
KAPI(64, link_secure_commit,        4, K_RL(0, 1, 0), K_W(2, ECC_P256_PUB), K_W(3, 2))
KAPI(65, link_secure_reveal,        3, K_RL(0, 1, 0), K_W(2, LINK_SECURE_SAS_LEN))
KAPI(66, link_secure_open,          7, K_RL(1, 2, 0), K_W(3, 1), K_WL(4, 2, 0), K_W(5, 2), K_W(6, 4))
KAPI(67, link_secure_seal,          7, K_RL(3, 4, 0), K_WL(5, 4, LINK_SECURE_OVERHEAD), K_W(6, 2))
KAPI(68, link_secure_resume,        4, K_RL(0, 1, 0), K_W(2, 16), K_W(3, 2))
KAPI(69, link_secure_end,           0)
KAPI(70, link_secure_paired,        0)
KAPI(71, link_secure_required,      0)
KAPI(72, link_secure_pairing,       0)
KAPI(73, link_secure_pair_poll_due, 0)
KAPI(74, link_secure_pair_poll_done, 0)
KAPI(75, link_secure_poll,          2)
KAPI(212, link_secure_strangers,    0)
KAPI(76, link_secure_status,        2, K_WL(0, 1, 0))
KAPI(108, link_secure_pair_abort,   0)

/* sandbox, display SPI (the DMA channel stays privileged), USB interrupt, console */
KAPI(77, sandbox_call,              2, K_CUST(CK_SANDBOX))
KAPI(78, sandbox_calls,             0)
/* the e-paper (kernel driver, epd_ssd1680.h; the kernel adds its band, kband.h) and the buttons / LEDs (kio.h):
 * the application has no access to SPI1 or the GPIO ports */
KAPI(188, epd_init,                 0)
KAPI(189, epd_request_reinit,       0)
KAPI(190, epd_refresh_start,        3, K_R(0, EPD_FB_SIZE), K_RO(1, EPD_FB_SIZE))
KAPI(191, epd_is_busy,              0)
KAPI(192, epd_take_error,           0)
KAPI(193, epd_dma_enabled,          0)
KAPI(194, epd_busy_pin,             0)
KAPI(195, epd_set_partial_lut,      1)
KAPI(196, epd_get_partial_lut,      0)
KAPI(197, epd_sleep,                0)
KAPI(198, epd_set_shown,            1, K_R(0, EPD_FB_SIZE))
KAPI(199, epd_last_refresh_ms,      0)
KAPI(200, kio_buttons,              0)
KAPI(201, kio_led,                  2)
/* bootloader self-update (bootupd.h): staged in flash, checked by the kernel, installed after the owner's hold */
KAPI(202, bootupd_begin,            0)
KAPI(203, bootupd_write,            3, K_RL(1, 2, 0))
KAPI(204, bootupd_check,            1, K_WO(0, sizeof(bootupd_info_t)))
KAPI(205, bootupd_arg,              0)
KAPI(206, bootupd_install,          0)
KAPI(207, bootupd_status_name,      1)
/* duress PIN (vault.h) */
KAPI(208, vault_set_duress,         1, K_STR(0))
KAPI(209, vault_clear_duress,       0)
KAPI(210, vault_duress_on,          0)
KAPI(82, kernel_usb_irq,            1)
KAPI(83, kernel_reset,              0)
KAPI(84, kernel_icache,             1)

/* device status for the console (also in the demo build) */
KAPI(85, fault_print,               1, K_CUST(CK_FAULT_REC))
KAPI(86, fault_stack_used,          0)
KAPI(87, fault_stack_size,          0)
KAPI(88, fault_cmd,                 2, K_CUST(CK_ARGV))
KAPI(89, tamp_print,                1, K_CUST(CK_TAMP_REC))
KAPI(90, tamp_enabled_sources,      0)
KAPI(91, tamp_status,               0)
KAPI(92, tamp_source_names,         3, K_WL(1, 2, 0))
KAPI(93, tamp_forget,               0)
KAPI(94, pvd_enabled,               0)
KAPI(95, pvd_events,                0)
KAPI(96, pvd_last_ms,               0)
KAPI(97, mpu_enabled,               0)
KAPI(98, mpu_region_str,            3, K_WL(1, 2, 0))
KAPI(99, crypto_selftest,           1)
KAPI(100, otp_selftest,             1)
KAPI(101, rtc_clock_cal_get,        0)
KAPI(102, rtc_clock_woke_by_timer,  0)
KAPI(103, fault_last,               0)           /* compared with NULL / passed back to fault_print only */
KAPI(104, tamp_last,                0)
KAPI(105, kernel_stack_report,      2, K_W(0, 4), K_W(1, 4))
KAPI(106, kernel_app_started,       0)
KAPI(107, kernel_calls,             0)
KAPI(110, devfp_get,                1, K_W(0, DEVFP_LEN))   /* public 5-byte device fingerprint only */
KAPI(151, devproof_answer,          2, K_R(0, DEVPROOF_CHALLENGE), K_W(1, DEVPROOF_ANSWER))   /* signs the challenge only */
KAPI(172, kernel_call_top,          3, K_WL(0, 1, 0))
/* caller's key and buffers only (selftest bench / gcm) */
KAPI(120, crypto_gcm_encrypt,       8, K_R(0, CRYPTO_KEY256), K_R(1, CRYPTO_GCM_NONCE), K_RLO(2, 3, 0), K_RL(4, 6, 0),
                                       K_WL(5, 6, 0), K_W(7, CRYPTO_GCM_TAG))
KAPI(121, crypto_gcm_decrypt,       8, K_R(0, CRYPTO_KEY256), K_R(1, CRYPTO_GCM_NONCE), K_RLO(2, 3, 0), K_RL(4, 6, 0),
                                       K_WL(5, 6, 0), K_R(7, CRYPTO_GCM_TAG))

#if INKVAULT_DEV_COMMANDS || KAPI_ALL_VENEERS
/* Development console only: in the demo build these stay kernel functions (the veneer
 * exists for the kernel's own callers) but have no table entry, so an unprivileged
 * call is a fault. */
KAPI(122, crypto_hmac_sha256,       5, K_RL(0, 1, 0), K_RL(2, 3, 0), K_W(4, CRYPTO_SHA256_LEN))
KAPI(123, crypto_last_error,        0)
KAPI(124, crypto_rng_get_stats,     1, K_W(0, sizeof(crypto_rng_stats_t)))
KAPI(125, ecc_p256_selftest,        0)
KAPI(126, pvd_simulate,             0)
KAPI(127, rtc_clock_cal_set,        1)
KAPI(128, nvm_erase_page,           1)
KAPI(129, nvm_get_stats,            1, K_W(0, sizeof(nvm_stats_t)))
KAPI(130, nvm_program,              3, K_RL(1, 2, 0))
KAPI(131, nvm_read,                 3, K_WL(1, 2, 0))
KAPI(132, tamp_test_debug,          0)
KAPI(133, tamp_test_ext,            0)
KAPI(134, tamp_test_rtc_overflow,   0)
KAPI(135, vault_wipe,               0)
KAPI(136, vlog_debug_dump,          2, K_CUST(CK_PRINTF))
KAPI(137, vlog_debug_offset,        1)
KAPI(138, vlog_gc,                  0)
KAPI(139, vlog_get,                 5, K_CUST(CK_RECORD_READ), K_WO(1, 1), K_WL(2, 3, 0), K_WO(4, 2))
KAPI(140, vlog_new_id,              0)
KAPI(141, vlog_sys_delete,          0)
KAPI(142, vlog_txn_abort,           0)
KAPI(143, vlog_txn_active,          0)
KAPI(144, vlog_txn_begin,           0)
KAPI(145, vlog_txn_commit,          0)
KAPI(146, vlog_txn_put,             4, K_CUST(CK_ENTRY_ID), K_RL(2, 3, 0))
KAPI(147, vlog_txn_test_cut,        1)
KAPI(31,  rtc_clock_set_unix,       1)           /* console 'time set': no confirmation */
KAPI(148, kconfirm_virtual,         1)           /* the console's emulated buttons count as pressed */
KAPI(149, kconfirm_grant_dev,       2)           /* console commands that change the vault */
KAPI(150, kband_copy,               2, K_WL(0, 1, 0))  /* the kernel's band for fb (tools/fb_png.py) */
#endif

#if INKVAULT_CCID
/* smart card (PIV applet and its key store) */
KAPI(160, piv_apdu,                 4, K_RL(0, 1, 0), K_W(2, PIV_RSP_MAX), K_W(3, 2))
KAPI(161, piv_cancel,               0)
KAPI(162, piv_generate_now,         2)
KAPI(163, piv_key_slots,            0)
KAPI(164, piv_pending,              0)
KAPI(165, piv_pin_reset,            0)
KAPI(166, piv_pin_tries,            0)
KAPI(167, piv_public_key,           2, K_W(1, 97))   /* up to a P-384 point */
KAPI(168, piv_reset,                0)
KAPI(169, piv_resume,               3, K_W(1, PIV_RSP_MAX), K_W(2, 2))
KAPI(170, piv_port_present,         0)
KAPI(171, piv_port_selftest,        0)
KAPI(213, piv_confirm_arg,          0)
KAPI(214, piv_puk_tries,            0)
#endif

#if INKVAULT_FIDO
/* FIDO2 security key (fido_auth.h): CTAP2 requests, the owner's answer checked against the kernel's hold */
KAPI(183, fido_request,             4, K_RL(0, 1, 0), K_W(2, FIDO_MSG_MAX), K_W(3, 2))
KAPI(184, fido_resume,              3, K_W(1, FIDO_MSG_MAX), K_W(2, 2))
KAPI(185, fido_cancel,              0)
KAPI(186, fido_pending,             1, K_W(0, sizeof(fido_pending_t)))
KAPI(187, fido_passkeys,            0)
#endif
