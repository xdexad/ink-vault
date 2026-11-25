# Capture scripts

Scripts for `firmware/tools/screens.py` (format: see the tool's header). They drive the board with
emulated buttons over the ST-LINK console and write PNG frames and GIFs.

**Use a demo vault only** (demo PIN `1A2B3C`, made-up entries): the GIFs show the Grid PIN entry
and the codes on screen.

```sh
python3 firmware/tools/screens.py run media/screens/scripts/unlock.txt media/screens --device
```

Demo vault used for the published GIFs (console, after `wipe.txt` or on a fresh board):

```
time set <unix UTC now>
vault create 1A2B3C
ui tz 60
ui geek
entry add email vix@example.com Tq7-maple-river-42 mail.example.com
entry add github vix-the-fox Fern!8shadow-Kite github.com
entry add bank vix.fox 8261-lantern-quiet bank.example
entry add router admin Xk3pq9Lw-Wq2 192.168.1.1
entry add forum foxtrot77 coffee-orbit-velvet-3 forum.example.net
totp add github JBSWY3DPEHPK3PXP
totp add email KRSXG5CTMVRXEZLUKN2XAZLSOR2HE2LU
totp add bank GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ 8 30 sha256
```

Keep the board awake while recording (`ui sleep 0`, afterwards `ui sleep 300`).
Order used: `wipe.txt`, (demo vault), `vix.txt`, `unlock.txt`, `totp.txt`, `generator.txt`.

| Script | Shows |
|---|---|
| `unlock.txt` | lock screen → Grid PIN → entry list (strict mode) |
| `totp.txt` | TOTP codes with big digits, next entry |
| `generator.txt` | password generator: characters, options, diceware passphrase |
| `wipe.txt` | geek mode: three wrong PINs, angry Vix before the last try, ghost after the erase. **Erases the vault** |
| `vix.txt` | geek mode: Vix dozing on the lock screen, wagging on the About screen |
