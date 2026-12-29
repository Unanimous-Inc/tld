# tld benchmark (on beasted, loadavg 3.25 2.73 3.08 4/2381 3106654)

| corpus | linker | median ms | min ms | reps | minor faults | vs mold |
|---|---|---:|---:|---:|---:|---:|
| small | tld | 4.15 | 2.65 | 11 | 73 | 0.42x |
| small | lld | 31.59 | 27.21 | 11 | 1776 | 3.16x |
| small | mold | 10.00 | 7.47 | 11 | 207 | 1.00x |
| small | gold | 13.43 | 10.96 | 11 | 956 | 1.34x |
| small | bfd | 19.01 | 13.63 | 11 | 1653 | 1.90x |
| medium | tld | 9.26 | 5.61 | 9 | 88 | 1.00x |
| medium | lld | 18.80 | 17.11 | 9 | 2211 | 2.02x |
| medium | mold | 9.29 | 8.13 | 9 | 209 | 1.00x |
| medium | gold | 15.86 | 14.26 | 9 | 1364 | 1.71x |
| medium | bfd | 26.61 | 24.57 | 9 | 2315 | 2.86x |
| large | tld | 7.96 | 7.17 | 7 | 149 | 0.48x |
| large | lld | 31.56 | 23.32 | 7 | 3502 | 1.89x |
| large | mold | 16.68 | 15.24 | 7 | 212 | 1.00x |
| large | gold | 26.69 | 24.93 | 7 | 2791 | 1.60x |
| large | bfd | 61.32 | 59.20 | 7 | 4300 | 3.68x |

## tld phase timings (min of 5 profiled runs)

| corpus | phase | min ms | median ms |
|---|---|---:|---:|
| small | map | 0.535 | 0.881 |
| small | parse | 0.099 | 0.176 |
| small | register | 0.593 | 0.948 |
| small | resolve | 0.029 | 0.047 |
| small | prescan | 0.082 | 0.093 |
| small | prepare | 0.013 | 0.021 |
| small | layout | 0.006 | 0.010 |
| small | finalize | 0.008 | 0.009 |
| small | copy | 0.295 | 0.357 |
| small | relocate | 0.044 | 0.058 |
| small | write | 0.171 | 0.218 |
| small | total | 2.086 | 2.929 |
| medium | map | 0.742 | 0.796 |
| medium | parse | 0.065 | 0.076 |
| medium | register | 0.773 | 0.949 |
| medium | resolve | 0.084 | 0.128 |
| medium | prescan | 0.068 | 0.138 |
| medium | prepare | 0.071 | 0.083 |
| medium | layout | 0.006 | 0.009 |
| medium | finalize | 0.041 | 0.056 |
| medium | copy | 0.410 | 0.586 |
| medium | relocate | 0.130 | 0.189 |
| medium | write | 1.003 | 1.450 |
| medium | total | 3.924 | 5.363 |
| large | map | 0.893 | 0.969 |
| large | parse | 0.083 | 0.090 |
| large | register | 1.178 | 1.218 |
| large | resolve | 0.298 | 0.314 |
| large | prescan | 0.145 | 0.167 |
| large | prepare | 0.184 | 0.262 |
| large | layout | 0.005 | 0.006 |
| large | finalize | 0.147 | 0.167 |
| large | copy | 0.573 | 0.604 |
| large | relocate | 0.271 | 0.307 |
| large | write | 1.926 | 2.248 |
| large | total | 5.881 | 7.395 |
