# tld benchmark (on beasted, loadavg 3.76 6.10 6.06 3/2561 2934990)

| corpus | linker | median ms | min ms | reps | minor faults | vs mold |
|---|---|---:|---:|---:|---:|---:|
| small | tld | 5.09 | 2.97 | 11 | 71 | 0.62x |
| small | lld | 20.23 | 17.78 | 11 | 1796 | 2.48x |
| small | mold | 8.17 | 6.91 | 11 | 211 | 1.00x |
| small | gold | 14.33 | 11.96 | 11 | 954 | 1.75x |
| small | bfd | 27.47 | 17.59 | 11 | 1653 | 3.36x |
| medium | tld | 9.59 | 5.72 | 9 | 137 | 0.75x |
| medium | lld | 32.66 | 24.27 | 9 | 2199 | 2.55x |
| medium | mold | 12.80 | 10.36 | 9 | 208 | 1.00x |
| medium | gold | 19.54 | 15.33 | 9 | 1364 | 1.53x |
| medium | bfd | 34.76 | 27.00 | 9 | 2317 | 2.72x |
| large | tld | 11.07 | 7.97 | 7 | 437 | 0.58x |
| large | lld | 28.02 | 27.30 | 7 | 3501 | 1.46x |
| large | mold | 19.23 | 18.32 | 7 | 211 | 1.00x |
| large | gold | 34.30 | 31.68 | 7 | 2791 | 1.78x |
| large | bfd | 73.17 | 64.21 | 7 | 4299 | 3.81x |

## tld phase timings (min of 5 profiled runs)

| corpus | phase | min ms | median ms |
|---|---|---:|---:|
| small | map | 0.466 | 0.932 |
| small | parse | 0.056 | 0.083 |
| small | register | 0.474 | 0.607 |
| small | resolve | 0.023 | 0.030 |
| small | prescan | 0.049 | 0.086 |
| small | prepare | 0.011 | 0.017 |
| small | layout | 0.004 | 0.007 |
| small | finalize | 0.005 | 0.009 |
| small | copy | 0.115 | 0.166 |
| small | relocate | 0.027 | 0.040 |
| small | write | 0.006 | 0.009 |
| small | total | 1.587 | 1.850 |
| medium | map | 0.735 | 1.105 |
| medium | parse | 0.161 | 0.275 |
| medium | register | 0.644 | 0.901 |
| medium | resolve | 0.110 | 0.124 |
| medium | prescan | 0.093 | 0.125 |
| medium | prepare | 0.090 | 0.098 |
| medium | layout | 0.012 | 0.014 |
| medium | finalize | 0.077 | 0.095 |
| medium | copy | 0.525 | 0.594 |
| medium | relocate | 0.122 | 0.219 |
| medium | write | 0.009 | 0.014 |
| medium | total | 3.118 | 3.840 |
| large | map | 1.026 | 1.267 |
| large | parse | 0.100 | 0.174 |
| large | register | 1.570 | 1.646 |
| large | resolve | 0.494 | 0.758 |
| large | prescan | 0.164 | 0.279 |
| large | prepare | 0.425 | 0.559 |
| large | layout | 0.007 | 0.011 |
| large | finalize | 0.324 | 0.418 |
| large | copy | 1.208 | 1.274 |
| large | relocate | 0.226 | 0.295 |
| large | write | 0.013 | 0.016 |
| large | total | 6.090 | 7.935 |
