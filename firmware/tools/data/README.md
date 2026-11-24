# Tool input data

| File | Source | License | sha256 |
|---|---|---|---|
| `eff_large_wordlist.txt` | https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt (downloaded 2026-11-24) | © Electronic Frontier Foundation, [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/) | `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e` |

`eff_large_wordlist.txt` is the input of `tools/gen_wordlist.py`, which re-encodes it (front coding,
33 KB) into `inkvault_cmake/app/gen/wordlist_eff.c` for the diceware passphrase generator. The host
test `tests/host/test_pwgen.c` checks every decoded word against this file.
