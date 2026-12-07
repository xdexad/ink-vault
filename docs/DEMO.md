# InkVault — demo runbook

How to show the computer side of InkVault in about four minutes (live or for a video), what each step proves, how to run the same demo without the
hardware, and what to do when something goes wrong. Everything shown uses synthetic data: fictional sites
served locally (`*.localhost`), a demo vault with made-up accounts, and the published test card number
4111 1111 1111 1111.

## Setup

| Part | What it is |
|---|---|
| Device | STM32 NUCLEO board with a 2.9" black/white/red e-paper panel and four buttons (B1 deny … B4 allow), plugged into the computer over USB |
| Computer | a Linux machine running the InkVault app (`inkvaultd`), the local model and Firefox (we use a ClockworkPi uConsole) |
| Demo sites | `python3 demo/server.py` serves DevHub, Northwind Bank, a look-alike bank, the eshop checkout and payment pages, multi-step sign-in pages and an SSO pair on port 8800 |
| Hotkey | Ctrl+Alt+P runs `python3 -m inkvault_app fill` on the active window |

Before you start, open these Firefox tabs (all signed out): DevHub · Northwind Bank · the look-alike
bank · eshop checkout · eshop payment. Unlock the device with its PIN. Check the clock once with a 2FA login:
the device computes the code from its own clock.

## The walkthrough (about 4 minutes)

Every step follows the same pattern: **hotkey → the e-paper shows who asks for what → the owner holds B4 →
the device types**. The computer never receives a password; it only gets the right to ask.

| # | Step | What the presenter does | What the audience sees | Time |
|---|---|---|---|---|
| 1 | Login | DevHub tab, hotkey, hold B4 | the e-paper shows the site (devhub.localhost) and the entry, then user name and password are typed, signed in | ~8 s |
| 2 | 2FA | Northwind tab, hotkey, hold B4 once | login typed, the 2FA page follows by itself, the 6-digit code computed by the device and typed, signed in (one hold for the whole sign-in with the flow grant) | ~8–11 s |
| 3 | Phishing | look-alike bank tab, hotkey | the device shows **BLOCKED** (the page looks like Northwind but the host is different); nothing is typed and there is no override | ~2 s |
| 4 | Form | eshop checkout, hotkey, hold B4 | the address form filled from an identity profile; the form is not submitted | ~9 s |
| 5 | Payment card | eshop payment page, hotkey, hold B4 | "card request · shop eshop.localhost · •••• 1111 · you type the CVV": name, number and expiry typed; the security-code box stays empty and **Pay is never pressed** | ~6 s |
| 6 | Multi-step sign-in | Northwind `/flow/signin`, hotkey, hold B4 once; on "Trust this browser?" click *Not now* | one hotkey follows identifier → password → 2FA; the agent waits for the owner's click and never clicks itself | ~10 s |
| 7 | Smart card | `ssh` with the OpenSC PKCS#11 module to a test server | the device acts as a USB smart-card reader with a PIV key made on the device; "PIV SIGN #n" on the e-paper, hold B4, logged in; lock the device and the card is gone | ~15 s |
| 8 | No software | stop the app; on the device open DevHub → TYPE | the device alone types user ⇥ password ⏎ as a USB keyboard; works on any computer, even without the app | ~10 s |

Optional, if asked: QR enrolment (a site's "turn on 2FA" QR code is read from the screen and stored on the
device after a hold), the fill history on the device and in the app, the USB drive that only appears while the
vault is unlocked.

### What to say at each step (one line each)

1. "The password never leaves the device until I allow it, and only for the site it belongs to."
2. "No phone: the device has its own clock and computes the code."
3. "The AI says the page looks like Northwind; the device checks the host and refuses. The final say is never
   the AI's."
4. "Identity profiles fill forms the same way, with the same confirmation."
5. "Cards too: the device shows which shop and the last four digits. The CVV is never stored, and InkVault
   never presses Pay."
6. "Real sign-ins span several pages. One hotkey follows them; trust, consent and push approvals stay yours."
7. "The same device is a smart card for SSH and corporate portals; every signature needs a press."
8. "And if there is no software at all, it is still a keyboard that knows your passwords."

## Without the hardware

The whole agent side runs against a simulated device with the same policy and a synthetic vault:

```bash
python3 demo/server.py                                     # terminal 1: demo sites on port 8800
(cd host && python3 -m inkvault_app daemon --mock --open)  # terminal 2: the app with a simulated device
(cd host && python3 -m inkvault_agent fill --mock)         # one fill of the active Firefox window
host/e2e/regress.sh                                        # every demo step end to end against the mock
```

In mock mode the "device screen" is printed instead of shown on the e-paper, and approvals are answered by the
simulated owner. The end-to-end harness (`host/e2e/run.py`) types into a virtual browser and checks from the
outside what arrived in each field.

## Fallbacks (decide within five seconds)

| Problem | Fallback |
|---|---|
| The local model is slow or down | The agent falls back to its rules (`--no-llm`); the demo pages are recognised without the model. Say "the model is optional; the device decides anyway." |
| The app or the computer misbehaves | Manual mode (step 8): the device types on its own from its menu. |
| A step stops ("not retrying", "asks again") | That is a safety rule, not a bug: say so, reload the page (F5) and start again. Never press the hotkey again on a half-filled form. |
| The 2FA code is rejected | The device clock is off; skip to step 3 and fix the clock afterwards (the app syncs it on connect). |
| USB stops working on the computer | Reboot the computer; avoid repeated unplugging during the demo. |
| Anything else | Show the recorded demo video. |

## Owner checklist (before the demo)

- Change the default PIV PIN of the smart card before the demo: `pkcs11-tool --module <path to
  opensc-pkcs11.so> --login --change-pin` (the device asks for a hold on "CHANGE PIV PIN?").
- Device unlocked, auto-lock long enough or off during the demo, e-paper clean.
- `info` on the device console shows the demo build's commit without "-dirty".
- The demo sites run; the five tabs are open, signed out; the app is running.
- One dry 2FA login (clock check) and one card fill (the card entry is on the device).
