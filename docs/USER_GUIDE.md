# InkVault user guide

This guide describes the InkVault device itself: the screen, the four buttons and what every screen does.
The desktop app is covered in [INSTALL.md](INSTALL.md), building and flashing in [BUILD.md](BUILD.md), the
wiring in [HARDWARE.md](HARDWARE.md) and the security model in [SECURITY.md](SECURITY.md).

> InkVault is a prototype on a development board. Development builds have a test console that can press
> buttons and enter a PIN: **never keep real secrets on a development build.** The demo build (`DEMO=1`)
> removes those commands; see [SECURITY.md](SECURITY.md) §3 and §8.

## 1. The device at a glance

- **Screen:** a 2.9" black/white/red e-paper, used in portrait (128 × 296). A status bar runs along the top
  (screen name on the left, a short status on the right), four soft keys sit at the bottom.
- **Buttons:** four push buttons beside the lower part of the screen, two per side:

  ```
     ┌──────────────┐
     │   content    │
     │              │
     │ [B1]    [B4] │      left thumb:  B1 (upper), B2 (lower)
     │ [B2]    [B3] │      right thumb: B4 (upper), B3 (lower)
     └──────────────┘
  ```

- **Soft keys:** the four boxes at the bottom of the screen are laid out like the buttons (B1 upper left, B4
  upper right, B2 lower left, B3 lower right) and name what each button does on the current screen. A dashed
  box means the button does nothing there; a filled (inverted) box marks the main action.
- **USB:** the board has two USB-C sockets. CN1 (ST-LINK) powers the board and carries the debugger and its
  serial console. CN13 is InkVault's own USB device: it is what the computer sees as a keyboard, the link to
  the desktop app, a small drive and, in builds with `CCID=ON` / `FIDO=ON`, a smart-card reader and a FIDO2
  security key.

The blue USER button of the Nucleo is not used.

## 2. Buttons and gestures

| Gesture | How | Used for |
|---|---|---|
| Short press | press and release | almost everything; acts on release |
| Hold (long press) | keep the button down for about 0.7 s | allowing a request (B4), forgetting paired computers (B4), undo / cancel in the backup-word picker (B1 / B2) |
| Repeat | keep holding after a hold | B1 / B2 keep scrolling in lists, menus, settings and history (every 0.25 s) |
| Chord | press a second button while the first is still down (before it counts as a hold) | **B3 + B4 locks** the device from any screen while it is unlocked; on the PIN screen B1 + B2 = back, B3 + B4 = cancel |
| Double press | — | recognised by the button driver, but no screen uses it, so a short press acts at once |

Conventions that hold on most screens: **B1** up / back, **B2** down, **B3** back (or the menu from the entry
list), **B4** open / confirm.

On every screen where the computer asks for permission: **hold B4 to allow, press B1 to refuse**. The hold
must start while that request is on the screen; a button that was already down when the request appeared
does not count.

**The black band at the top.** While the device waits for such a hold, the top of the screen shows a black band
with two lines in white, for example `DELETE` / `github.com` or `SET CLOCK (UTC)` / `2026-12-13 14:05`. The
security core of the firmware writes this band itself, from what it will really allow, not from what the rest of
the screen says. Read the band before you hold B4: if it does not match what you want, press B1. The hold counts
from the moment the band is on the screen, so a hold that started while the screen was still changing needs a
moment longer.

## 3. First start

1. Connect the e-paper **before** powering the board (see [HARDWARE.md](HARDWARE.md)), then plug in CN1 and
   CN13.
2. The **boot** screen shows a short self-test for about three seconds: crypto known-answer tests, TOTP test
   vectors, the hardware key, the clock, USB and the vault. It should end with `> self-test passed`. A
   failed self-test blocks unlocking. The lines at the bottom thank STMicroelectronics and Elektor.
3. Without a vault the device shows **no vault yet**. Press **CREATE** (B4).
4. Enter a new 6-symbol PIN on the grid (section 4). The symbols are hex: `0–9` and `A–F`. The status bar
   shows `1/2`; then enter the same PIN again (`2/2`). If the two entries differ, the screen says
   "PINs differ, retry" and starts over.
5. The device shows "vault created · PIN set · keep a backup!" and opens the (empty) entry list.

Next steps:

- **Set the clock.** 2FA codes need the right time. The desktop app sets the clock when it connects (only from
  a computer whose clock is synchronised over NTP); a large change asks "SET CLOCK?" on the device.
- **Set up the backup words** (menu → backup words, section 8.6) and make a first backup from the desktop app.
- **Add entries** in the desktop app. Every new or changed entry is confirmed on the device. The device itself
  can only add passwords made by its generator (section 8.5).

## 4. Unlocking with the Grid PIN

From the lock screen press **UNLOCK** (B4), or **TOTP** (B3) to go straight to the 2FA codes after the PIN.

The PIN screen shows a 4 × 4 grid with the sixteen symbols `0–9 A–F` in a random order. Each symbol takes two
presses:

1. **Row:** press the button that belongs to the row holding your symbol. The status line says
   "pick ROW of symbol".
2. **Column:** the chosen row is highlighted; press the button that belongs to the column holding your symbol
   ("pick COLUMN").

Rows (top to bottom) and columns (left to right) follow the reading order of the button block:

| Row / column | Button |
|---|---|
| 1st | B1 (upper left) |
| 2nd | B4 (upper right) |
| 3rd | B2 (lower left) |
| 4th | B3 (lower right) |

A small 2 × 2 icon next to each row (and above each column while a column is chosen) fills the corner of the
matching button, and the soft keys repeat it, so there is nothing to memorise.

- The grid is reshuffled by the hardware random number generator **after every symbol**, so someone watching
  your fingers learns nothing about the PIN.
- The entered symbols are never drawn: six boxes fill up instead.
- **B1 + B2** (chord) steps back: it undoes the row choice, or removes the last symbol.
- **B3 + B4** (chord) cancels and returns to the lock screen.
- The status bar shows the attempts left (`tries 3`).

## 5. Wrong PINs and the wipe

The vault allows **three consecutive wrong PINs**. The failure counter is written to flash *before* each check,
so switching the board off does not give extra guesses; a correct PIN resets it.

- After a wrong PIN the device shows **WRONG PIN** and the tries left. **RETRY** (B4) opens the grid again,
  **LOCK** (B3) returns to the lock screen.
- With one try left the screen warns "next failure WIPES the vault · backup ready?".
- The third wrong PIN **erases the vault**: the whole vault area of the flash is erased (entries, settings,
  fill history, paired computers, the backup key and, with `CCID=ON`, the smart-card key). The screen says
  **VAULT ERASED**. Only the display mode is kept. **SETUP** (B4) creates a new vault with a new PIN; then
  restore your last backup from the desktop app (section 11).

Anyone holding the device can therefore erase it on purpose. That is by design: keep a current backup.

**Duress PIN** (optional, Settings → duress PIN → SET, entered twice). A second PIN for the moment someone
forces you to unlock: entered instead of your PIN, it erases the whole vault area at once (as above) and opens
a **new, empty vault** whose PIN is the duress PIN, with your settings unchanged. The device then looks like
one that was reset and set up again, and works normally. It costs no attempt, also with one try left. It must
differ from your PIN (the device refuses the same one either way round); hold OFF (B4) on the row removes it.
Nothing comes back without your backup, so keep one current, and remember: erasing is all it does. Anyone
who copied the flash before, or knows what the vault held, is not fooled.

## 6. Locking, idle screen and sleep

The vault locks:

- by hand: menu → **lock now**, or the chord **B3 + B4** from any unlocked screen;
- after the **auto-lock** time without a button press (settings; never in the middle of typing);
- when the computer goes away (**usb lock**, on by default): the USB connection is unplugged, unconfigured or
  suspended for 1.5 s. It is armed only after the device was connected to a computer while unlocked, so a
  device unlocked on a power bank keeps working. It can be switched off only on the device;
- when the supply voltage drops (for example while unplugging);
- when the computer sends a lock command over the link (allowed even without pairing: locking is a
  nuisance at worst, never a leak).

Locking wipes the vault key and every decrypted value from memory, stops any typing, ejects the USB drive and
redraws the screen with a full refresh, which also removes faint ghosts of earlier content.

**Lock screen.** Shows the time and date (or "clock not set"), the USB state in the status bar (`USB +` when a
computer has configured the device, `USB -` otherwise) and the **device fingerprint**: a small mirrored 5 × 5
picture beside a code such as `fp 7K3Q-9XAB` and "is it yours?". With **host info** on and the app connected it
also shows the computer's CPU and memory load.

The fingerprint lets you tell your own device from a swapped or look-alike one. It is made inside the chip
from its hardware unique key, which cannot be read out (not even with a debugger), so another board cannot
compute your device's code. It is public, not a secret: **write the code down** (or take a photo of the
picture) when you set the device up; the about screen shows it too. Check it before you enter your PIN. **If
the code or the picture differs, the device is not yours**: do not enter the PIN. The code uses the characters
0-9 and A-Z without I, L, O and U, so nothing can be misread. It never changes, also not after a wipe or a
restore; the console command `fp` prints it with the picture. The fingerprint is shown openly, so a fake
built by someone who has seen your screen could show a copy of it: it catches a swap by anyone else, not one
by a person who had a close look at your device first.

**A paired computer checks the device for you** (firmware 1.5). When you pair a computer (section on the secure
link), it also keeps the device's public *proof key*, which comes from the same hardware unique key. Every time
the device is plugged in, before you type the PIN, the desktop app sends it a random question that only the
genuine chip can answer with a valid signature. A look-alike that copies the fingerprint picture cannot answer.
The Device view shows "device proof checked"; if the answer is wrong the app shows **Device check failed** and
refuses to fill or read anything: do not type the PIN on that device. From a terminal:
`python3 -m inkvault_agent.link verify`. A computer paired with earlier firmware learns the key the next time
the vault is unlocked while it is connected.

With firmware 1.8 the pairing also keeps the device's fingerprint code. While the device is locked, the app's
"Unlock InkVault on the device" card names it: "check that the device's lock screen shows the code 7K3Q-9XAB".
The code comes from this computer's own record of the pairing, not from the device that is plugged in now, so
the check by eye and the check by signature support each other. A computer paired earlier learns the code at
the next unlock.

**Idle screen.** If the device stays unlocked without a button press for the **idle screen** time (settings),
it replaces whatever was open (an entry, a 2FA code) with a neutral screen: the time, "screen idle · vault
still open", the auto-lock time and, with host info on, the computer's CPU / memory bars and the latest notice
from the app (fixed texts such as "fill done", "fill blocked", "clock synced", "entry expires", "backup due").
**LOCK** (B3) locks; any other button returns to the entry list. The idle screen never interrupts typing, a
running fill or a request, and the auto-lock keeps counting.

**Vix's mood (geek mode).** On the idle screen the fox says what she makes of the vault's safety, the most urgent
thing first: "tamper seen!" (a tamper event was recorded before this start; the first unlock after it also shows
her scared for a moment), "fill blocked!" (the app's notice), "unknown PC" (a computer the device does not know asked
for the encrypted link: a pairing you forgot on the device, or one you refused), "2 wrong PINs" (wrong PINs were typed before this unlock),
"weaker settings" (a later or no auto-lock, or the USB-loss lock off, compared with a new vault), "backup due",
"check passwords" (the password check would list reused or weak ones; it runs on the way to the idle screen),
"entry expires", "old passwords" (set over a year ago). Her face changes with it; for the first five at any hour
and without her props, for the others only by day (at night she sleeps on, and the line still says it). With nothing of that she follows
the time of day and says "all safe". She never names an entry or counts passwords; everything is forgotten at the
lock. **POKE** (B1) pokes her: a face and a word for each poke, crosser the more pokes in a row, then dizzy; a few
seconds later she is herself again. A poke is not use: the auto-lock keeps counting and the notice stays. Console:
`ui mood [good|old|expires|passwords|backup|weaker|pins|stranger|blocked|tamper|auto]`, `ui poke`.

**Fox-fire.** When a backup has gone to the computer, or the backup words are saved, Vix lights her fox-fire: a
picture in colour that needs the slow three-colour refresh (about 20 s), so it stays up to 30 s (or until OK).
Console: `ui scene foxfire|scared`.

**Status page from the computer.** With **pc text** on as well (off by default; switching it on needs a hold of
B4, like other settings that protect less), a paired computer may put its own page on the idle screen: up to six
gauges (CPU, memory, temperature, disk, usage limits such as a 5-hour and a weekly window with the time to their
reset) and one note, for example "build finished". Everything from the computer is drawn inside an inverted
**FROM COMPUTER** frame, so it can never pass for one of the device's own screens; it comes only over the encrypted
link, only while unlocked, and is dropped on lock. A long note turns its page every 6 s. The desktop app sends the
page every 30 s (setting "Send the status page"); the note comes from `python3 -m inkvault_app ctl note "text"` (empty text clears
it), and usage limits from `~/.config/inkvault/limits.json` (`{"windows": [{"label": "5h", "used_pct": 23,
"resets_at": <unix>}]}`), which any tool may write. In geek mode Vix sits beside the clock and reads the page:
alert when a gauge is over 90 % or its text says it failed ("FAIL", "error", "down"), suspicious over 75 %, else
the face of the time of day; POKE works here too. Console: `ui page [demo|alert]`, `ui hosttext on|off`.

The gauges and their order are the setting **Gauges, in order** on the Settings page (`page_gauges` in
`~/.config/inkvault/settings.json`; default `cpu,ram,temp,limits`). At most six are shown. Besides `cpu`, `ram`,
`temp`, `disk` and `limits`, four more sources can be added; each is off until its name is in the list, and
everything is worked out on the computer:

- **`ci`: the latest CI run.** Set **CI: GitHub repository** (`page_ci_repo`) to `owner/name`. The app runs the
  GitHub command-line tool (`gh run list`) at most every 2 minutes, so `gh` must be installed and logged in
  (`gh auth login`); the app itself keeps no token. The gauge reads `ci ok` (bar full), `ci FAIL` (bar empty),
  `ci cancel`, `ci queued` or `ci run 3m` while a run is going (the bar fills over 10 minutes).
- **`next`: the next calendar event.** Set **Calendar** (`page_ics`) to an `.ics` file (for example one another
  program keeps in sync) or to the calendar's `https://` or `webcal://` address; it is read at most every 10
  minutes. Only events of the next 24 hours count. The gauge's label is the start time and its text the title,
  cut to 8 characters: `14:30 … Standup`; `tm 09:00` is tomorrow, `tomorrow` an all-day event, `now` an event
  that began less than 5 minutes ago. The bar fills during the last hour before the start. Without an event:
  `next none`. Daily and weekly repeats (with interval, count, end date, weekdays and exceptions) and time zones
  are understood; an event that repeats in another way (monthly, yearly) counts with its first date only. A
  calendar's "private address" contains a secret: it is kept in `settings.json`, which only you can read; if you
  prefer, keep the calendar in a file instead.
- **`mail`: unread mail.** Set **Mail** (`page_mail`) to a Maildir folder (`~/Maildir`; checked every 30 s) or to
  `imaps://user@imap.example.org` (optionally `:port` and `/mailbox`, default `INBOX`; checked every 2 minutes,
  encrypted IMAP only). The IMAP password is read only from `~/.netrc` and never stored by the app:

      machine imap.example.org login user password <password>

  (`chmod 600 ~/.netrc`). The gauge reads `mail 3 new`; the bar is full at 10 unread mails.
- **`cmd`: your own gauges.** Put a command line into `settings.json` by hand, for example
  `"page_cmd": "~/bin/page-status"` (it cannot be set from the app window). It runs every 30 s, without a shell
  (wrap pipes in `sh -c '…'`), for at most 10 s, and prints either JSON, `{"label": "build", "pct": 40,
  "text": "3/8"}` or a list of such objects, or lines `label pct text` (`-` for no bar). It gets as many
  gauges as the others leave free.

A source that is not set up shows `unset`; one that fails shows a short reason instead of its value (`no gh`,
`gh auth`, `no file`, `net err`, `timeout`, `no pass`, `login`, `exit 2`, `bad out`, `err`). A failing source
never stops the page, and a good value stays for a few minutes after a single failed check.

**Sleep.** When the vault is locked (lock, setup, wrong-PIN or erased screen) and nothing has happened for the
**sleep** time (no button, no console or link traffic), the device draws a neutral sleep screen ("InkVault ·
asleep. screen holds no secrets · press B4 to wake"), disconnects from USB and enters the chip's Standby mode.
The e-paper keeps the picture without power and the clock keeps running. **B4 wakes it**: the chip restarts
and shows the lock screen. While asleep the computer does not see the device.

**Power saving while awake.** Between events the processor waits for the next interrupt instead of polling (in
the idle screen it is awake about a quarter of the time). When no computer uses the device (no USB host, for
example on a power bank), nothing was pressed for 5 s, the console has been quiet for a minute and nothing moves on
the screen or the LEDs, the chip goes into its Stop mode a second at a time. Memory and the unlocked vault stay;
any button wakes it at once, the auto-lock and the sleep timer keep their times. With a USB host the device never
uses Stop. Console: `power` (CPU load, counters, why Stop is or is not allowed), `power sleep|stop on|off` for
measurements. On a development board with the console in use, typing wakes the chip as well (the first character
may be lost; B3 then wakes it within a second).

## 7. LEDs

| LED | State | Meaning |
|---|---|---|
| LD3 blue | on | vault unlocked |
| LD3 blue | short blink every 2 s | locked (or no vault yet) |
| LD3 blue | off | LEDs switched off in the settings, or asleep |
| LD2 red | slow blink (0.5 s on / 0.5 s off) | the manual typing screen is open (section 8.2): the device is about to type. This warning blinks even with the LEDs switched off |
| LD1 green | flickers | e-paper data transfer (the LED shares a pin with the display clock line) |

The ST-LINK's own LEDs belong to the debugger and are not controlled by InkVault.

## 8. Screens

### 8.1 Entry list (`~/vault`)

The home screen of an unlocked device. Each row shows a tag and the title:

| Tag | Entry |
|---|---|
| `pw` | password (also a password entry with a 2FA secret) |
| `otp` | 2FA (TOTP) only |
| `nt` | note |
| `key` | key |
| `id` | identity profile (personal or work) for forms |
| `card` | payment card; the row shows `•` and the last four digits |
| `vpn` / `ssh` | a password entry bound to a VPN client or SSH (`app:` binding) |

On the right a row may carry an **expiry marker**: `12d` when the entry expires within 30 days, an inverted box
`!5d`, `!5h` or `!` when it expires within 7 days or has expired. Markers need a set clock. With host info on
and the app connected, the status bar shows the computer's load (`c24 r67`) instead of the entry count.

**Pinned entries** stay at the top of the list in either order (among themselves in the same order as the rest);
their tag has a folded top-right corner. Pin or unpin an entry by **holding BACK** (B1) on its entry screen, in the
desktop app (entry editor → "Pinned"), or on the console with `entry pin <id> on|off`.

The desktop app's entry editor also writes **notes** (up to 160 characters; a "Note" entry is a title and its text).
The app never reads a note back: it only knows that one is stored, can replace it or remove it. Read it on the
device (section 8.2).

Keys: **B1 / B2** move (hold to scroll; after about two seconds of holding the list moves a page at a time),
**OPEN** (B4) opens the entry, **MENU** (B3) opens the main menu; **holding MENU** jumps to the next initial letter
(in A-Z order the next letter group, after the last one back to the first). The list holds every entry of the
vault (up to 446), in the order the entries were added, or A-Z by title with the setting **list order** (section
8.10). Console: `ui list` prints the list in its on-screen order.

### 8.2 Entry screen and manual typing

The entry screen shows the title, user name, the password **masked as dots**, the URL, the expiry date and,
for an entry with a 2FA secret, the current code with the seconds left. An entry with a note shows "hold SHOW
to read": the note text appears only while B2 is held (wrapped to the screen) and is cleared on release like the
password; a note longer than the screen turns its pages every 4 seconds while B2 stays held ("1/2" on the note
line). Pressing any other key while SHOW is held hides the secret first and does nothing else. The password line
shows how long ago the password was set ("3 d ago", "14 mo ago"; only when the clock is set and the device saw the
change). The bottom lines remind you that
typing uses the US keyboard layout.

| Button | Action |
|---|---|
| BACK (B1) | back to the list; **hold** to pin the entry to the top of the list, or unpin it |
| SHOW (B2) | **shows the password (and the note) only while B2 is held**; on release a fast black/white refresh clears it |
| OTP (B3) | the big 2FA screen, if the entry has a 2FA secret |
| QR (B3) | for an entry without 2FA but with an `http(s)` URL: the site address as a QR code for your phone (section 8.8) |
| TYPE (B4) | opens the manual typing screen |

Identity profiles show the name, street, city, postal code, country, phone and e-mail (never the birth date or ID
number); BACK is B1 and TYPE is B4. Payment cards show the holder, `•••• •••• •••• 1234`, the expiry and "CVV:
not stored, you type it"; they have only BACK, because a card is typed only through a confirmed card request
from the desktop app.

**Manual typing** works without any software on the computer. The screen lists what can be typed:
"user Tab pass Enter", "user name", "password", "2FA code", and for identity profiles "full name",
"address (TAB)" and single fields. **B1 / B2** choose, then:

1. click into the field on the computer;
2. press **TYPE** (B4). The device counts down "typing in 3 s" (the red LED blinks); **STOP** (B3 or B1)
   cancels;
3. the device types the value as a USB keyboard and shows "typing... keep the focus on the field".

Without a computer on CN13 the device says "no computer · connect the USB cable (CN13)". A 2FA code cannot be
typed while the clock is not set. **BACK** (B3) leaves without typing. Manual typing is recorded in the history
as "typed (device)".

### 8.3 2FA codes (`totp`)

Opened from the menu (**2FA codes**), from an `otp` entry, with OTP on an entry, or with TOTP on the lock screen.
It shows the entry title, the user name, the code in large digits, a bar and "N s left", the next code, and the
algorithm and period (for example `sha1 30s`). The local time is in the status bar. The screen refreshes every
two seconds.

**prev / next** (B1 / B2) step through all entries with a 2FA secret, **BACK** (B3) returns to the list,
**TYPE** (B4) opens manual typing with "2FA code" selected. Without a set clock the screen says
"clock not set".

### 8.4 Main menu

**MENU** (B3) on the entry list. **B1 / B2** move, **OPEN** (B4) opens, **BACK** (B3) returns to the list.

| Item | What it does |
|---|---|
| generator | password and passphrase generator (8.5) |
| 2FA codes | the 2FA screen (8.3) |
| backup words | set up the six backup words (8.6) |
| history | the fill history (8.7) |
| password check | weak and reused passwords (8.9a) |
| drive files | the vault files of the USB drive: list, open, delete, show on the drive (section 12) |
| focus timer | work in rounds with breaks, Vix keeps you company (8.4f) |
| computers | paired computers; the value shows how many (8.9). Builds with the encrypted link only (default) |
| stack | falling blocks fill a memory stack (8.4e); builds with `GAMES=ON` only, stores nothing |
| firewall | a shooter: defend the vault against marching malware (8.4a); builds with `GAMES=ON` only, stores nothing |
| defrag | break fragmented blocks with a bouncing ball (8.4b); builds with `GAMES=ON` only, stores nothing |
| worm | a worm crawls through memory and eats packets (8.4c); builds with `GAMES=ON` only, stores nothing |
| packer | push data blocks together until they pack into a 2M block (8.4d); builds with `GAMES=ON` only, stores nothing |
| settings | device settings (8.10) |
| about | name, firmware version, project link, thanks, licences, how full the vault is ("24 entries, 3% full") and the device fingerprint (picture and `fp` code, section 6; in geek mode the code under the name); in geek mode Vix the fox wags (B4 plays it again) |
| lock now | locks the vault |

### 8.4a firewall (game, `GAMES=ON`)

Malware marches sideways in four rows of six and steps down at every edge: worms (30 points), hooks (20) and
bugs (10). Your cannon on the bottom row moves with **LEFT** (B2) / **RIGHT** (B3) (hold to repeat) and fires with
**FIRE** (B4); one shot is in the air at a time. Four firewall walls take two hits per brick, from either side.
The malware drops bugs: a bug that reaches the cannon costs a life (three to start). Shoot a packet crossing the
top row for 50-150 points. A cleared wave gives 100 points and a life (up to five); the next wave starts lower and
moves faster. The game is over when the lives run out or the malware reaches the cannon row.

**PAUSE** (B1) stops and continues; **B2 + B3** together quit; after the game **AGAIN** (B4) or **QUIT** (B2). The game
moves one step every 0.6-1.0 s, about as fast as the e-paper refreshes. Like the other game it stores nothing
(the best score lasts until the next restart), and a lock, the idle screen or a request from the computer ends
it. Console: `firewall [start|state|quit]` (`state` prints the field).

### 8.4b defrag (game, `GAMES=ON`)

Rows of fragmented blocks wait at the top; your read head on the bottom row bounces a ball into them. Blocks take
one hit, the dense ones in the top row two; bad sectors (from level 2) never break and do not count. **LAUNCH** (B4)
sends the resting ball up; **LEFT** (B2) / **RIGHT** (B3) move the head two cells (hold to repeat). Where the ball lands
decides its way back: the head's edges send it sideways, the middle straight up, and a move of the head just before
the bounce sends it that way. A ball that gets past the head is lost (three to start). A clean level gives a bonus;
the three layouts repeat, a little faster each round.

**PAUSE** (B1), **B2 + B3** to quit, **AGAIN** / **QUIT** after the game, as in firewall. It stores nothing, and a lock, the
idle screen or a request from the computer ends it. Console: `defrag [start|state|quit]`.

### 8.4c worm (game, `GAMES=ON`)

A worm crawls through a 16 x 24 grid of memory cells, one cell per step. **LEFT** (B2) and **RIGHT** (B3) turn it
relative to the way it is heading; a second press before the next step turns it one step later, so two presses
make a U-turn. Each data packet it eats makes it one cell longer and is worth 10 points times the level. Every five
packets the level rises: the worm moves a little faster (0.8 s per step down to 0.6 s) and a firewall cell appears
on the grid. The game is over when the worm hits the edge, its own body (the cell its tail is just leaving is
fine) or a firewall cell.

**PAUSE** (B1) stops and continues; **B2 + B3** together quit; after the game **AGAIN** (B4) or **QUIT** (B2). Like
the other games it stores nothing (the best score lasts until the next restart), and a lock, the idle screen or
a request from the computer ends it. Console: `worm [start|state|quit]` (`state` prints the grid).

### 8.4d packer (game, `GAMES=ON`)

Data blocks of 1K, 2K, 4K ... lie in a 4 x 4 grid. Each key pushes every block as far as it goes: **UP** (B1),
**DOWN** (B4), **LEFT** (B2), **RIGHT** (B3). Two equal blocks that meet pack into one block twice the size
(1K + 1K = 2K ... 1M + 1M = 2M), and the size of the new block is added to the score. A block packed in a push
does not pack again in the same push, and of three equal blocks in a row the two nearest the edge pack. After
every push that moved something a new block (1K, now and then 2K) comes in on a free cell, drawn with a dashed
outline. A push that moves nothing changes nothing.

The goal is a **2M** block ("2M packed!" at the top); the game goes on after it and is over when no push moves
anything. Bigger blocks look heavier (an outline, a dark top strip, solid black, solid with a white outline), and
the gauge at the bottom of each block fills towards 2M.

**B2 + B3** together quit; after the game **AGAIN** (B4) or **QUIT** (B2). The screen changes only after a push
(no timer). Like the other games it stores nothing (the best score lasts until the next restart), and a lock, the
idle screen or a request from the computer ends it. Console: `packer [start|state|quit]` (`state` prints the
grid).

### 8.4e stack (game, `GAMES=ON`)

Blocks of four cells fall into a stack 10 cells wide and 20 high. **LEFT** (B2) / **RIGHT** (B3) move the falling
block, **TURN** (B4) turns it, **DROP** (B1) drops it to the bottom. A full row clears; clearing several rows at once
scores more, and every ten rows the level rises and the blocks fall faster. The game is over when a new block has
no room at the top.

**B2 + B3** together quit; after the game **AGAIN** (B4) or **QUIT** (B2). It stores nothing, and a lock, the idle
screen or a request from the computer ends it. Console: `stack [start|state|quit]` (`state` prints the stack).

### 8.4f Focus timer

Four rounds of work, each followed by a short break; after the fourth round a long break, then **done**. Times:
25 / 5 / 15 minutes, **TIMES** (B1) on the first screen switches to 50 / 10 / 20 and 15 / 3 / 10.

| Screen | Keys |
|---|---|
| ready | **START** (B4), **TIMES** (B1), **BACK** (B3) |
| running | **PAUSE** / **RESUME** (B4), **SKIP** (B1) ends this part now, **STOP** (B2) ends the timer, **BACK** (B3) leaves the screen while the timer keeps running |
| done | **AGAIN** (B4), **CLOSE** (B3) |

The screen shows the minutes left (it changes once a minute, never every second), a progress bar, the round,
what comes next and when this part ends. Vix works with a tomato, yawns over a cup during breaks and wears a
hat in winter. Once started, the parts follow each other by themselves. When a part ends the red LED flashes
and the timer takes over a calm screen (idle screen, entry list, menu); elsewhere it waits. While it runs the
idle screen's status bar says `focus 12m` or `break 3m`, the lock screen shows it in its bottom frame, and the
device does not go to sleep. The auto-lock works as always. Nothing of the vault is on this screen.
Console: `focus [start [work [break [long]]]|pause|resume|skip|stop|open|fast on|off]` (`fast on`: a minute
lasts 5 s, for a demo).

### 8.5 Generator (`gen --trng`)

Makes a password from the hardware random number generator and shows it with its entropy in bits and the
active options.

- **AGAIN** (B1): a new password.
- **OPTS** (B2): the options editor. **B1 / B2** move, **CHANGE** (B4) changes the row, **DONE** (B3) stores
  the options and makes a new password. Options: mode (`chars` or `diceware`), length (8 to 64 characters) or
  number of words (4 to 10, from the EFF large list of 7776 words, joined by `-`), the classes `a-z`, `A-Z`,
  `0-9`, symbols (`!#$%&*+-=?@_`; at least one class stays on) and "no 0O1lI" (leave out look-alike
  characters). Default: 20 characters, all classes.
- **SAVE** (B4): stores the password as a new password entry titled `gen MMDD-HHMM` and opens it; add the user
  name and site later in the desktop app.
- **BACK** (B3): discards the password.

The password exists only in memory until it is saved. It is wiped when you leave the screen or the device
locks, and the screen is cleaned on the way out.

### 8.6 Backup words

The six backup words open your encrypted backup files. The computer never sees them.

1. **SHOW** (B4) on the intro screen. If words exist already, the screen warns that new words replace them and
   that older backups still need the old words.
2. The device draws six words from the EFF list with the hardware random number generator and shows them once.
   Write them on paper. **DONE** (B4) continues, **CANCEL** (B3) aborts.
3. Two checks: "WORD n?" with four choices, one per button (the icons and soft keys show which button). A
   wrong answer shows the words again.
4. The device derives the backup key (a few seconds, with a progress bar) and stores the key, never the words.
   "words saved. make a backup in the desktop app".

The words are wiped from memory and the screen is cleaned when the flow ends. Making the backup file itself
("EXPORT BACKUP?") and restoring it are started from the desktop app (section 11).

### 8.7 History

The fill history: up to 64 records, newest first, five per page. Each record shows the local time, the result
(`typed`, `partly typed`, `nothing typed`, `refused`, `BLOCKED`, `no entry`, `timed out`, `flow step`,
`sign-in moved`, `typed (device)`, `new pw saved`, `old pw kept`), the site (the end of a long host name,
where the real domain is) and the entry title or the reason. Never a secret.

**newer / older** (B1 / B2), **BACK** (B3).

### 8.8 QR code of a site

From an entry with an `http(s)` URL (QR, B3): a QR code of the site address reduced to
`scheme://host/path` (no user name, query or fragment), the host in a frame and "public: no secret". It hides
itself after 120 s or with **HIDE** (B1). Wi-Fi passwords and other secrets are never shown as a QR code.

### 8.9 Computers

The computers paired with this device (up to four), newest first, each with a short id (`#1A2B3C4D`) and the
pairing date. A paired computer reopens the encrypted link after every unlock without a new code.

**Hold FORGET** (B4) forgets **all** of them and ends the current encrypted session; each computer then needs
the six-digit code again. **BACK** (B3) returns to the menu.

### 8.9a Password check

Menu **password check** looks at every password in the vault and lists the entries to fix:

- **reused**: the same password in two or more entries; rows with the same letter (`=A`, `=B`, …) share one
  password;
- **weak** (`!`): under 8 characters, one character type only (only digits, only lower-case letters, …) and
  shorter than 16, a well-known password (also with up to four digits after it, like `password123`), or a
  password that contains the entry's user name;
- **old** (`~`): set more than a year ago. The device notes the date itself whenever a password changes (with the
  clock set); passwords that came in before firmware 1.0 have no date and are never called old.

Reused rows come first, grouped, then the weak ones, then the old ones (up to 96 rows). Below the list the selected row says why.
**B1 / B2** move, **OPEN** (B4) shows the entry (its **BACK** returns to the check), **BACK** (B3) returns to the
menu. Change a password on the site first, then in the vault (desktop app, or a change-password fill on `NEWPW=ON` builds, section 9).

The comparison runs in the privileged part of the firmware: the screen code receives only entry numbers and
flags, never a password. Equal passwords are found with a keyed tag (a random key made at the first check after
each start) and then compared exactly. The console has the same check as `vault check` (titles and reasons only).

### 8.10 Settings

**B1 / B2** move, **CHANGE** (B4) steps to the next value, **BACK** (B3) stores the changes in the vault and
returns to the menu. Changes apply at once; a `*` in the status bar means they are not stored yet,
`SAVE ERR` that storing failed. Three help lines under the list explain the selected row. The rows do not all
fit on the screen: arrows at the end of the divider line show that more rows are above or below.

| Row | Values (default first where it applies) | Meaning |
|---|---|---|
| mode | strict, geek | strict: plain screens; geek: Vix the fox and small jokes. On the idle screen she follows the time of day (asleep with a moon at night, yawning over coffee in the morning, sly in the sun by day, proud with a cup of tea in the evening), wears a knitted hat from December to February with snow by day, celebrates New Year's Eve with stars, and now and then peeks in from a side of the screen or hangs from its top edge and says a word. Console `ui peek [right\|left\|top]`, `ui vix [night\|morning\|day\|evening] [winter\|newyear\|plain]` or `ui vix auto`. Display only |
| auto-lock | 2 min; off, 30 s, 1, 5, 10 min | lock after no button was pressed for this long |
| time zone | +00:00; −12:00 … +14:00 | local time = UTC + offset. CHANGE opens an editor: B1 +15 min, B2 −15 min (hold to repeat), OK (B4), CANCEL (B3). The clock itself is kept in UTC; 2FA codes do not depend on this setting |
| leds | on, off | the blue status LED; the red typing warning always blinks |
| sleep | 5 min; off, 1, 2, 10 min | Standby after this long while locked; the screen stays, B4 wakes |
| idle screen | 5 min (2 min in the demo build); off, 1, 2, 10 min | hide the open screen after no button for this long; does not lock |
| full refresh | rare; normal, off | flashing cleanup of e-paper ghosting: rare = after 200 partial refreshes or 10 min idle, normal = after 50 or 2 min, off = never for cleanup (screens with red still refresh fully) |
| usb lock | on, off | lock when the computer is unplugged or sleeps (1.5 s) |
| host info | on, off | idle and lock screens show the computer's CPU / memory and app notices (numbers and fixed codes only) |
| pc text | off, on | the idle screen shows a paired computer's status page in its own words, in a "FROM COMPUTER" frame; on needs a hold of B4 |
| theme | light, dark | dark: white on black on every screen (red stays red). Console: `ui theme light\|dark` |
| list order | added, A-Z | the entry list in the order the entries were added, or A-Z by title (case ignored; equal titles in the order they were added). Console: `ui order az\|added` |
| clock | `HH:MM` or `not set` | read only; set over USB by the desktop app |
| PIN | `6 symbols` | CHANGE asks for the current PIN, then the new PIN twice. The current PIN is checked exactly like an unlock: a wrong one costs an attempt and leaves the device locked. B3 + B4 cancels |
| duress PIN | `off` / `on` | SET (B4) asks for the duress PIN twice (section 5); hold OFF (B4) removes it. It must differ from the PIN. Console: `vault duress <PIN>\|off` |
| screen clean | `flash` (`running` while it runs) | START (B4) cleans a ghosted panel: full refreshes in black, red, white and patterns, about 21 s each, until any button is pressed (that press does nothing else) or the **clean time** is over. A panel stored for years can show an old image faintly; leave it running for half an hour or more. The vault still locks on time; the device does not sleep while it runs; a request from the computer stops it. Console: `epd restore [minutes] [all\|solid\|pattern]`, `epd restore stop` |
| clean time | 10 h; 30 min, 1 h, 3 h | how long screen clean runs unless a button stops it. Console: `ui cleantime 30\|60\|180\|600` |
| firmware | `vX.Y…` | ABOUT (B4) opens the about screen |
| update | `over USB` | hold UPDATE (B4) to put the device into its firmware update mode, see [13a](#13a-updating-the-firmware-over-usb) |

Settings that protect less are stored only after a hold: a longer **auto-lock** (or off) and **usb lock**
off. BACK then shows **SAVE SETTINGS?** with the new values and the band `WEAKER SETTINGS` / `lock 10m usb on`;
hold B4 to store them, or press B3 (UNDO) to keep the old ones. A shorter auto-lock or usb lock on is stored
without a question.

The desktop app can change some settings too; every such change asks "CHANGE SETTING?" on the device. The
computer may switch **usb lock** on, never off.

## 9. Requests from the computer

The desktop app never gets a stored password, 2FA seed or card number. Whenever it wants something that
matters, the device shows the request in plain words and waits for you. The request ends with a refusal if
nothing is pressed for 60 s.

A request can take over the lock, list, entry, 2FA, menu, about, message and idle screens. It does not
interrupt PIN entry, typing, the generator, the settings, the backup words or another request; the app is told
the device is busy, so go back to the entry list and try again.

**General requests** show a title, up to five lines and "asked by the computer. not you? press DENY".
**Hold B4 (about 0.7 s) to allow, DENY (B1) to refuse.**

| Title | Asked when |
|---|---|
| ALLOW HOST? | the app starts a session. The screen lists what it may read: titles, user names, URLs, names, addresses, the end of a card number; never passwords, 2FA seeds or notes |
| ADD ENTRY? / CHANGE ENTRY? / DELETE ENTRY? | an entry is added, edited or deleted from the app |
| IMPORT? | the computer imports passwords (section 10a): one question for up to 250 **new** entries. While it lasts, nothing can be changed or deleted without its own question |
| SET CLOCK? | a clock change larger than a small allowance; shows the old and new time |
| EXPORT BACKUP? | the app asks for an encrypted backup ("the computer gets only ciphertext") |
| RESTORE ALL? | a restore; shows the backup date, its entry count and that it replaces all entries here |
| MERGE BACKUP? | a merge; shows the backup date, its entry count, that it keeps all entries here and adds what is new |
| CHANGE SETTING? | a device setting changed from the app |
| UPDATE FIRMWARE? | the app wants to reboot the device into the USB update mode. Allow it only if you are flashing firmware yourself |
| NEW BOOTLOADER? | the computer sent a new bootloader, already checked by the device (old → new version, key). Allow it only if you are installing one yourself; keep the device powered |
| NEW PASSKEY, REGISTER KEY, SIGN IN, SECURITY KEY | a website asks through the browser (`FIDO=ON` builds, section 10c): create a passkey, register the device as a security key, sign in, or "which key?" when several are plugged in. The site's name is in the kernel band at the bottom |
| PIV SIGN #n, PIV KEY #n, REPLACE PIV KEY?, NEW CERTIFICATE?, CHANGE PIV PIN?, CHANGE PIV PUK?, UNBLOCK PIV PIN?, RESET PIV PIN? | smart-card operations (`CCID=ON` builds, section 10d). A signature or key request cannot show what is signed or decrypted: allow it only right after you started it yourself |

**Fill requests.** When you press the fill hotkey in the desktop app, the device shows who asks for what:

- the **site** in a frame (a long host is shortened from the left, so the real domain stays visible), the entry
  (or the identity profile for a form), the list of fields that **will be typed**, and `link SECURE` or
  `link PLAIN`;
- if several entries fit the site, **next / prev** (B2 / B3) choose one;
- a countdown bar shows the time left. **Hold B4 to ALLOW, DENY (B1) to refuse.**
- a card request shows the shop's host in full, the card title and its last four digits, what will be typed
  and "you type the CVV".

After you allow, the **typing** screen ticks off each field ("values never shown"). Keep the browser window in
front: if the focus moves, typing stops. **STOP** (B1) ends the fill. The **fill ended** screen lists what was
typed and what was not, and closes after 8 s or with any button. Nothing from an ended fill is typed later.

The device refuses on its own, and says so:

- **BLOCKED**: the page looks like one of your services but the site is different ("looks like … but the site
  is …"). Nothing is typed and there is no override.
- **NO ENTRY / NO PROFILE**: no entry is bound to this site (an entry fills only the exact host of its URL; to
  cover subdomains put `*.` before the host in its URL), or no identity profile of the requested kind exists.
- **SIGN-IN MOVED** (`FLOW=ON` builds): a multi-page sign-in moved to another host; that host needs its own
  confirmation.
- **NEW PASSWORD** (`NEWPW=ON` builds): after a change-password fill the device asks whether the site accepted
  the new password: **hold SAVE** (B4) keeps the new one, **NO** (B1) keeps the old one. This question has no
  timeout.

## 10. Pairing with the desktop app

The encrypted link is set up once per computer (builds without `SECURE=OFF`). From the device side:

1. Unlock the device and start pairing in the app's setup guide.
2. The device shows "a computer wants an encrypted link. compare the code with its screen:" and a **six-digit
   code** in large digits (two groups of three). The app shows a code too.
3. **Same code: hold B4** (SAME). **Different code: press B1** (DIFFERENT), and do not pair. The request ends
   by itself after 60 s.

After that the computer is listed under menu → computers and reopens the encrypted link by itself after every
unlock. Until the first pairing, fill screens say `link PLAIN`. Forgetting is done on the device (section 8.9).

## 10a. Importing passwords from a browser or another password manager

Export the passwords as a CSV file (Chrome / Edge / Brave: Settings → Passwords → Export; Firefox: Passwords →
⋯ → Export; Safari: File → Export → Passwords; Bitwarden: Tools → Export vault → .csv; KeePassXC: Database →
Export → CSV; 1Password 8: File → Export → CSV; Proton Pass: Settings → Export → CSV; Dashlane: Settings →
Export → CSV; LastPass: Advanced options → Export). Logins are imported, and the secure notes of Bitwarden,
Proton Pass and LastPass become note entries (read them on the device by holding SHOW); aliases, cards and archived
items are listed as skipped. Favourites (Bitwarden, 1Password, LastPass) are pinned to the top of the list. Then, on the computer with the unlocked device attached:

```bash
cd host
python3 -m inkvault_agent.link import-csv ~/Downloads/passwords.csv --dry-run   # what would be added
python3 -m inkvault_agent.link import-csv ~/Downloads/passwords.csv
```

The device shows **IMPORT?** with the number of new entries; **hold B4** once. The entries are added
one after the other ("importing k of n" on the screen) and history lists one "import" record. Entries whose title
is already on the device are skipped (running the import again adds nothing twice); several logins of the same
site get the user name in the title. A user name or password outside plain ASCII is skipped and listed, because
the device types with a US keyboard layout. TOTP codes (an otpauth:// link or a plain base32 secret) come
along. Notes are kept whole up to 3900 bytes (firmware 1.3; older firmware shortens them to about 200 bytes).

**Delete the CSV file afterwards**: it holds every password in plain text.

The desktop app does the same: Vault → **Import CSV**.

### SSH keys

Vault → **Import SSH keys** in the desktop app, or on the command line:

```bash
cd host
python3 -m inkvault_agent.link import-ssh --dry-run    # the keys found in ~/.ssh
python3 -m inkvault_agent.link import-ssh             # or import-ssh DIR
```

Every private key in `~/.ssh` (OpenSSH or PEM, with or without a passphrase; Ed25519, ECDSA, RSA up to 4096
bits) becomes a note **ssh <file name>** holding the key file exactly as it is, with its public key line. One
**IMPORT?** hold covers all of them; keys already on the device are skipped. The files in `~/.ssh` are not
changed. The device keeps the key, it does not use it: it never signs with it (with `CCID=ON` it has its own
smart-card keys for that, section 10d). A key with a passphrase stays protected by it; keep the passphrase as a
password entry bound to `app:ssh` if you want the device to type it.

## 10b. Exporting: back to a browser, another manager or ~/.ssh

The device never hands out its secrets over USB. An export starts from an encrypted backup (section 11) and is
opened **on the computer** with the six backup words. Do it only on a computer you trust: the words are typed
there, and the result holds every secret in clear text.

In the desktop app: Backup → **Export**: pick the backup, the format and type the words; the file goes to
`~/Downloads` (mode 0600). On the command line:

```bash
cd host
python3 -m inkvault_agent.link export BACKUP.ivbak --format browser -o passwords.csv
python3 -m inkvault_agent.link export-ssh BACKUP.ivbak -o ~/restored-ssh
```

| Format | For |
|---|---|
| `browser` | CSV for Chrome, Edge, Brave, Opera, Vivaldi, Firefox and Safari (Passwords → Import): logins with a web address |
| `bitwarden` | Bitwarden CSV (logins with their 2FA, secure notes); Proton Pass and 1Password read it too |
| `keepassxc` | KeePassXC / KeePass CSV (Group, Title, Username, Password, URL, Notes, TOTP) |
| `txt` | everything, readable, for a printed copy in a safe |
| `json` | the vault JSON that `python3 -m inkvault_agent.link load-vault --vault FILE` loads into a device again |
| `totp-qr` | an HTML page with one QR code per 2FA secret: open it in a browser and scan each code with the authenticator app on your phone, then close and delete it. Self-contained (nothing loads from the network). The device itself never shows a 2FA secret, not even as a QR code |
| SSH key files (`export-ssh`) | every note made by the SSH import, written back as the key file (0600) and its `.pub` into a new directory (0700); existing files are never overwritten |

Identity profiles and payment cards are in `txt` and `json` only. Import the file, then **delete it**.

## 10c. Passkeys and security-key sign-in (`FIDO=ON`)

In a build with `FIDO=ON` the computer also sees InkVault as a **FIDO2 security key**. Websites that offer
passkeys or security keys (WebAuthn) use it through the browser; no InkVault software is needed. On Linux the
system gives the logged-in user access to it by itself (systemd recognises FIDO devices).

- **Register:** on the website choose "add a passkey" or "add a security key". The device shows **NEW PASSKEY**
  (the site keeps nothing on the device but its name) or **REGISTER KEY**, with the site's name in the band.
  Hold B4 to allow, press B1 to refuse. A passkey becomes an entry of type `passkey` (tag `fido`) in the entry
  list: site and user name, nothing secret.
- **Sign in:** the device shows **SIGN IN** and the site; hold B4. If you have several passkeys for one site, the
  browser asks which one after your hold.
- **The vault must be unlocked.** The unlocked vault is the "user verification" websites ask for, so the browser
  never asks for a security-key PIN. While locked, the browser gets a refusal.
- **Delete** a passkey like any entry (desktop app, entry list); also remove it from the website's account
  settings. Passkeys are not in backups: after a restore, or on a new device, register it again with each site.
  A wipe of the vault ends every passkey and security-key registration of this device.
- The browser's "reset security key" is refused: wiping the vault is the reset.
- Console `fido` shows whether the security key is connected, the number of passkeys and the last requests
  (never a key).

## 10d. Smart card (`CCID=ON`)

In a build with `CCID=ON` the computer also sees a **USB smart-card reader with a PIV card** in it, for SSH,
VPN, mail signing or sign-in with a card through standard middleware (OpenSC, PKCS#11). The card is "inserted"
only while the vault is unlocked.

- **Three keys**, each ECC P-256 or P-384, made on the device and never exported:
  - **9A** (authentication): SSH and sign-in. A signature needs the PIV PIN once per session.
  - **9C** (digital signature): signs mail or documents. Every signature needs the PIN right before it.
  - **9D** (key management): decrypts what was encrypted to its certificate (key agreement).
- **Make a key** on the unlocked device: console `ccid gen 9c p384` (slot and curve, default `9a p256`), or from the
  computer with a PIV tool. The device shows **REPLACE PIV KEY?** with the slot; hold B4. A self-signed certificate
  comes with it; a program may put another certificate in its place (**NEW CERTIFICATE?**, B4).
- **Every use needs a hold**: **PIV SIGN #n** (9A, 9C) or **PIV KEY #n** (9D, "to decrypt"). The device cannot show
  what is signed or decrypted: allow it only right after you started that yourself.
- **PIN and PUK**: the defaults are PIN `123456` and PUK `12345678`, 3 tries each. Change both from the computer
  (**CHANGE PIV PIN?** / **CHANGE PIV PUK?**, B4). Three wrong PINs block the PIN: unblock it with the PUK and a new
  PIN (**UNBLOCK PIV PIN?**, B4), or on the device with console `ccid pinreset` (B4: PIN and PUK back to the
  defaults). The PIV PIN has nothing to do with the device PIN.
- Console `ccid status` shows the keys (slot and curve), the PIN and PUK tries left; `ccid pub 9d` prints a
  public key; `ccid selftest` checks both curves on the crypto engine.
- Keys are not in backups. A replacing restore deletes them; a merge keeps them.

## 11. Restoring a backup

Restoring is started from the desktop app on an unlocked device (after a wipe, create a new vault with SETUP
first).

1. The device asks **RESTORE ALL?** with the backup's date and entry count, and warns that it replaces all
   entries here (and deletes the smart-card keys and the passkeys of `CCID=ON` / `FIDO=ON` builds). Hold B4 to allow.
2. If the device does not hold the key for this backup, it asks for the **six backup words**. Each word is
   picked by narrowing the alphabetical word list: the screen splits the current range into four parts, each
   showing its first and last word, and you press the button of the part that holds your word (about seven
   presses per word). **Hold B1** undoes a step, **hold B2** cancels. Words already entered are not shown
   again, only how many are done. If the words do not match, the device says "no match, try again".
3. The key derivation takes a few seconds; then "backup restored · N entries".

A restore is all or nothing: until it completes, the old entries stay in place.

**Add new instead of replacing (merge).** The backup list in the desktop app has two buttons per backup:
**Add new…** and **Restore…**. Add new merges: the device asks **MERGE BACKUP?** ("keeps all N here", "adds what is
new"; the kernel's band says "MERGE BACKUP · adds new entries"), and after the hold (and the words, as above) it adds
every entry of the backup that it does not already have in exactly the same form. Nothing is deleted or changed:
an entry edited since the backup comes back as a second entry with the old fields, smart-card keys and passkeys stay,
and the device keeps its own backup words. A merge writes the entries one by one; if it is interrupted, what it
added stays, and the same merge again adds only the rest. It ends with "backup merged · N added". Command line:
`firmware/tools/inkvault_link.py restore FILE --merge`. Needs firmware 1.8.0 or later.

**Device settings.** The encrypted backup holds entries only. When the desktop app makes a backup it also keeps
the device settings of that moment (mode, auto-lock, sleep, time zone, refresh, LEDs, idle screen, host info, list
order, theme; nothing secret) in a small file next to it (`….ivbak.settings.json`, readable only by you). The
backup's **Settings…** button puts them back: the device shows each changed setting as old → new and asks for a
hold of B4 each time. The USB-loss lock off and the auto-lock off are never kept (they are set on the device only).

## 12. The USB drive

While the vault is unlocked, the device also appears as a small USB drive ("INKVAULT", 1 MB). Nothing on it is
stored: the device builds every sector when the computer reads it. While the device is locked the
computer sees a card reader without a card; locking ejects the drive before the vault key is wiped.

It holds `README.TXT`, `FILES.TXT` and, if you allow it, your **vault files**. A vault file is a note whose
binding (URL) is `file:<name>`, for example a VPN profile stored as a note bound to `file:office.ovpn` (up to
3900 bytes; letters, digits and `. _ - +` in the name, at most 40 characters). `FILES.TXT` says how many vault
files there are; the files themselves appear only after you allow it on the device:

1. menu → **drive files**: the screen lists the vault files by name and size (B1 / B2 move);
2. hold **B4**: the drive disappears for a few seconds (long enough for the computer to unmount it) and comes back
   with the files;
3. hold **B4** again removes them; locking always does.

The same screen is a small file manager: **OPEN** (B4) shows a file's name, size and entry (never its content);
there **ENTRY** (B1) opens the entry, and **DELETE** (B4) deletes the file after a hold of B4 on the kernel's black
band, which names the entry ("DELETE" and its title); B3 keeps it. Console: `ui drive [open]`.

While shown, any program on the computer can read them, as with any USB stick. A file's content is decrypted
only when the computer reads it. Change a vault file on the device or in the app and the drive is re-inserted
with the new content.

**Storing a file from the computer.** Copy a file of up to 3900 bytes onto the drive and wait a moment (or eject
the drive). The device shows **FILE FROM COMPUTER** with its name and size over a calm screen (list, idle screen,
menu, drive screen); a hold of **B4** keeps it in the vault as a vault file (a note bound to `file:<name>`), **B3**
drops it. Either way the drive is re-inserted. What the computer writes stays only in the device's RAM until then:
nothing reaches the vault without the hold, and a re-insert or a lock forgets it. One file at a time; hidden and
dot files (`._name`) are ignored, and a file that is too big can only be dropped. Console: `msc` (written sectors,
new file), `msc save` / `msc drop` on development builds.

## 13. Keyboard layout

The device types as a standard USB keyboard and sends **US key codes**. The computer must use the **US (English)
keyboard layout** while the device types, or characters come out wrong (for example `y` and `z` swapped on a
German layout, or symbols changed). Add US as a second layout and switch to it, or keep it as the only layout.
Characters a US keyboard cannot type are not typed.

## 13a. Updating the firmware over USB

No programmer is needed: the device takes new firmware over its own USB. Since 1.3.0 the device's own bootloader
does it, and it takes **signed firmware only**:

- it checks the signature of every update file before it erases anything;
- it checks the installed firmware at every start;
- a file that is changed, damaged or signed by someone else is refused;
- the firmware you have keeps running.

1. On the computer, from `host/` of a checkout of the repository (or the installed desktop app's environment),
   with the `.ivfw` file of a release:

   ```bash
   python3 -m inkvault_agent.link update inkvault-X.Y.Z.ivfw
   ```

   Or in the desktop app: **Settings → Device → Update firmware…** and pick the `.ivfw` file.

   The device shows **UPDATE FIRMWARE?**: hold B4. Or start it on the device: settings → **update** → hold
   UPDATE (B4; a click does nothing), then the PIN, checked exactly like an unlock (a wrong one costs an
   attempt). B3 + B4 cancels.
2. The vault locks and the screen says **UPDATE MODE**, with the current version and the device fingerprint.
   After the screen refresh (about 20 s) the device restarts into its bootloader. The computer now sees a serial
   port "InkVault update" instead of InkVault, and the blue LED blinks.
3. The command sends the file (about 10 s), the bootloader checks and writes it page by page, and the new
   firmware starts. The vault is kept: it lives in the second flash bank, which the update does not touch.

**If something goes wrong.** An update that is cut off (cable pulled, power lost) leaves the device in update
mode at every start until a good file is sent: run the same command again. To get into update mode without the
firmware, hold **B1 and B4 while plugging the device in**. A refused file (red LED) changes nothing. If update
mode waits for 5 minutes without anything written, the device starts the firmware it has.

Upgrading from 1.2.0 or earlier needs the ST-LINK once, because older devices have no InkVault bootloader yet
(`FLASHING.txt` in the release package, or [BUILD.md](BUILD.md)). The details of the file and the checks are in
[firmware/UPDATE_FORMAT.md](../firmware/UPDATE_FORMAT.md).

**A new bootloader** (firmware 1.5 and later) comes as an `.ivbl` file and is installed by the running firmware,
with the vault unlocked:

```bash
python3 -m inkvault_agent.link boot-update inkvault_boot-N.ivbl
```

Allow the computer if asked, then the device shows **NEW BOOTLOADER?** with the old and the new version: hold
B4. The device accepts only a bootloader signed with a key its current bootloader trusts (a release device: a
newer release bootloader only). The copy takes a fraction of a second; do not unplug the device during the
command. The new bootloader runs from the next start (`dfu` on the console shows its version).

## 14. What the screen shows and never shows

An e-paper keeps its last picture without power, so the firmware is careful about what it draws.

**Shown on purpose:**

- titles, user names, URLs and expiry dates of entries; addresses and contact data of identity profiles;
- 2FA codes (they expire within seconds);
- a password or a note only while B2 is held on its entry, a new password on the generator screen, and the backup
  words once during their setup; each is cleaned off the panel with a fast refresh when you let go or leave;
- site QR codes (`scheme://host/path` only), for at most 120 s.

**Never shown:**

- the PIN or its symbols (only filled boxes);
- the values typed during a fill ("values never shown");
- a card number beyond its last four digits, and the CVV (it is not stored at all);
- the birth date and ID number of an identity profile;
- the backup words during a restore (only how many are done);
- anything on the sleep screen, the idle screen or the lock screen beyond the time, the device fingerprint and
  the computer's load.

The idle screen hides an open entry or code after a few minutes, and locking redraws the whole panel. One limit
remains: if the board loses power while a 2FA code or an open password is on the screen, it stays visible
([SECURITY.md](SECURITY.md) §7, point 9).

## 15. Troubleshooting

| Symptom | What to do |
|---|---|
| Lock screen shows `--:--` "clock not set", 2FA screens say "clock not set" | The clock was lost (the Nucleo has no backup battery, so a power loss resets it; Standby and resets keep it). Connect the desktop app on a computer with NTP time; it sets the clock. A large change asks "SET CLOCK?" on the device |
| 2FA codes are rejected by a site | The device clock is off. Let the app set it again. The time zone setting only changes what the screens show |
| Faint ghosts of earlier screens, grey areas | Normal for e-paper after many fast refreshes. Lock and unlock (locking does a full refresh), or set settings → full refresh to `normal` |
| An old image shows through (a panel stored for a long time) | Settings → screen clean → START, leave it for half an hour or more, press any button to stop |
| Red parts look dark or missing | Red appears only after a full refresh (about 21 s, the panel flashes); fast refreshes keep black and white only |
| The board resets or the display stays blank after connecting the panel | The panel was hot-plugged and tripped the board's over-current protection. Unplug the board, connect the panel, then power the board |
| The computer does not see the device | Use CN13 with a cable that carries data (CN1 is the debugger). Check the lock screen: `USB -` means no computer configured the device. If the device is asleep, press B4. On Linux the link port needs the `dialout` group ([INSTALL.md](INSTALL.md)). If USB on the computer stops responding after many re-plugs, restart the computer |
| The app connects but cannot fill | Unlock the device; fills need an unlocked vault and, once a computer is paired, the encrypted link |
| A request does not appear on the device | The device is on a screen that cannot be interrupted (PIN, typing, generator, settings, backup words). Return to the entry list and try again |
| Typing produces wrong characters | Switch the computer to the US keyboard layout (section 13) |
| "no computer · connect the USB cable (CN13)" when typing | Manual typing needs a computer on CN13 |
| The USB drive is empty or missing | It exists only while the vault is unlocked; vault files only after menu → drive files → hold B4, until the next lock |
| Boot screen says `SELF-TEST FAILED` | The crypto self-tests failed and unlocking is blocked. Reset the board; if it persists, reflash the firmware |
| The device locked by itself | Auto-lock, usb lock (the computer was unplugged or went to sleep) or a supply drop. Adjust auto-lock and usb lock in the settings |
