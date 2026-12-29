# tld benchmark — mold's suite (on beasted, loadavg 2.13)

Source: mold 3.1.0's own ELF test programs (`tests/elf/*.sh` from
`rui314/mold`, cloned 2026-12-29) plus SQLite 3.55.0 amalgamation. For each
test, the link command mold itself runs was captured from the test script and
replayed byte-for-byte with tld and with mold; times are the median wall time of
the link invocation over 9-11 runs. Verification runs the linked program (or
the mold test script itself where the program needs setup). A row whose output
does not verify is recorded as a gap, never as a timing win.

| Program | mold ms | tld ms | tld verification / gap |
|---|---:|---:|---|
| mold `hello-dynamic` | 16.65 | 12.54 | **pass** — prints `Hello world` |
| mold `hello-static` | 54.41 | 11.73 | **pass** — static binary prints `Hello world` |
| SQLite 3.55.0 amalgamation (`sqlite3` + `shell.c`) | 19.85 | 18.27 | **pass** — `select 1+1` prints `2` |
| mold `abs-reloc-promotion` | 19.99 | 15.80 | gap — links, but runtime output is not `1 1` (copy-relocation/promotion handling) |
| mold `copyrel` | 36.78 | 30.78 | gap — links, but runtime output is not `42 42 1` (copy relocations) |
| mold `common-archive` | 46.49 | 31.17 | gap — links, but common/archive runtime output is not `5 0 0 -1` |
| mold `init-array-priorities` | 9.49 | 9.09 | gap — links, but init-array priority order output is wrong |
| mold `build-id` | 84.02 | 60.85 | gap — links, but build-id length/style expectations differ (tld uses a fast digest, not the requested algorithm bytes) |
| mold `gc-sections` | 24.83 | — | gap — tld fails (`cannot open libgcc_s.so.1`; and `--gc-sections` is not implemented) |
| mold `tls-ie` | 33.71 | — | gap — tld fails (`unsupported relocation type 22`, TLS) |
| mold `version-script` | — | — | gap — script requires version script support; tld does not emit symbol versions (link command input was a temporary object) |

All link invocations used the test script's own flags; where tld linked a row
but the test's runtime assertion failed, the failure is the gap listed above.
The parity gaps are also recorded in `docs/mold-parity.md`.
