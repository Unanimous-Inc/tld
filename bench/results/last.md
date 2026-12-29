# tld benchmark (on beasted, loadavg 7.74 6.64 5.62 3/2367 966579)

| corpus | linker | median ms | min ms | reps | minor faults | vs mold |
|---|---|---:|---:|---:|---:|---:|
| small | tld | 3.21 | 2.41 | 11 | 180 | 0.38x |
| small | lld | 17.06 | 16.29 | 11 | 1784 | 2.03x |
| small | mold | 8.41 | 8.10 | 11 | 208 | 1.00x |
| small | gold | 16.51 | 16.14 | 11 | 955 | 1.96x |
| small | bfd | 21.27 | 18.95 | 11 | 1653 | 2.53x |
| medium | tld | 5.49 | 5.17 | 9 | 676 | 0.49x |
| medium | lld | 24.70 | 24.31 | 9 | 2201 | 2.22x |
| medium | mold | 11.11 | 10.55 | 9 | 209 | 1.00x |
| medium | gold | 20.14 | 19.83 | 9 | 1364 | 1.81x |
| medium | bfd | 36.12 | 34.89 | 9 | 2316 | 3.25x |
| large | tld | 17.64 | 15.69 | 7 | 1826 | 0.76x |
| large | lld | 32.65 | 32.22 | 7 | 3493 | 1.41x |
| large | mold | 23.22 | 18.41 | 7 | 212 | 1.00x |
| large | gold | 38.56 | 36.67 | 7 | 2791 | 1.66x |
| large | bfd | 88.79 | 84.52 | 7 | 3790 | 3.82x |

## tld phase timings (min of 5 profiled runs)

| corpus | phase | min ms | median ms |
|---|---|---:|---:|
| small | map | 0.270 | 0.283 |
| small | parse | 0.102 | 0.106 |
| small | register | 0.145 | 0.685 |
| small | resolve | 0.362 | 0.413 |
| small | prescan | 0.047 | 0.053 |
| small | prepare | 0.017 | 0.018 |
| small | layout | 0.007 | 0.011 |
| small | finalize | 0.009 | 0.013 |
| small | copy | 0.198 | 0.222 |
| small | relocate | 0.043 | 0.047 |
| small | write | 0.007 | 0.010 |
| small | total | 1.825 | 1.924 |
| medium | map | 0.580 | 0.605 |
| medium | parse | 0.112 | 0.121 |
| medium | register | 0.674 | 0.840 |
| medium | resolve | 0.513 | 0.515 |
| medium | prescan | 0.094 | 0.112 |
| medium | prepare | 0.113 | 0.119 |
| medium | layout | 0.005 | 0.006 |
| medium | finalize | 0.138 | 0.152 |
| medium | copy | 0.247 | 0.307 |
| medium | relocate | 0.094 | 0.111 |
| medium | write | 0.005 | 0.007 |
| medium | total | 2.671 | 2.898 |
| large | map | 1.997 | 2.100 |
| large | parse | 0.456 | 0.751 |
| large | register | 4.038 | 4.051 |
| large | resolve | 1.548 | 1.661 |
| large | prescan | 0.410 | 0.653 |
| large | prepare | 0.939 | 0.976 |
| large | layout | 0.014 | 0.020 |
| large | finalize | 1.274 | 1.379 |
| large | copy | 0.665 | 0.794 |
| large | relocate | 0.481 | 0.862 |
| large | write | 0.010 | 0.012 |
| large | total | 12.909 | 14.063 |
