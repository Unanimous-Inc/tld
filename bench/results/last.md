# tld benchmark (on beasted, loadavg 4.18 7.23 7.69 4/2326 2760660)

| corpus | linker | median ms | min ms | reps | minor faults | vs mold |
|---|---|---:|---:|---:|---:|---:|
| small | tld | 3.58 | 2.95 | 11 | 76 | 0.31x |
| small | lld | 21.26 | 18.94 | 11 | 1783 | 1.83x |
| small | mold | 11.63 | 8.16 | 11 | 209 | 1.00x |
| small | gold | 22.37 | 19.51 | 11 | 955 | 1.92x |
| small | bfd | 18.14 | 14.47 | 11 | 1653 | 1.56x |
| medium | tld | 6.21 | 4.64 | 9 | 81 | 0.55x |
| medium | lld | 21.48 | 19.45 | 9 | 2216 | 1.92x |
| medium | mold | 11.21 | 8.84 | 9 | 209 | 1.00x |
| medium | gold | 16.76 | 15.76 | 9 | 1364 | 1.50x |
| medium | bfd | 33.28 | 27.95 | 9 | 2316 | 2.97x |
| large | tld | 8.65 | 5.73 | 7 | 117 | 0.43x |
| large | lld | 29.44 | 25.94 | 7 | 3501 | 1.47x |
| large | mold | 20.06 | 17.94 | 7 | 210 | 1.00x |
| large | gold | 31.46 | 30.13 | 7 | 2790 | 1.57x |
| large | bfd | 69.97 | 66.13 | 7 | 4300 | 3.49x |

## tld phase timings (min of 5 profiled runs)

| corpus | phase | min ms | median ms |
|---|---|---:|---:|
| small | map | 0.656 | 0.675 |
| small | parse | 0.043 | 0.056 |
| small | register | 0.604 | 0.685 |
| small | resolve | 0.026 | 0.028 |
| small | prescan | 0.058 | 0.065 |
| small | prepare | 0.014 | 0.016 |
| small | layout | 0.006 | 0.006 |
| small | finalize | 0.007 | 0.009 |
| small | copy | 0.343 | 0.372 |
| small | relocate | 0.036 | 0.038 |
| small | write | 0.187 | 0.239 |
| small | total | 2.067 | 2.154 |
| medium | map | 0.933 | 1.040 |
| medium | parse | 0.083 | 0.088 |
| medium | register | 0.669 | 0.849 |
| medium | resolve | 0.132 | 0.183 |
| medium | prescan | 0.104 | 0.151 |
| medium | prepare | 0.088 | 0.100 |
| medium | layout | 0.007 | 0.007 |
| medium | finalize | 0.071 | 0.093 |
| medium | copy | 0.296 | 0.447 |
| medium | relocate | 0.114 | 0.236 |
| medium | write | 1.072 | 1.292 |
| medium | total | 3.823 | 4.988 |
| large | map | 0.931 | 1.348 |
| large | parse | 0.078 | 0.190 |
| large | register | 1.247 | 1.614 |
| large | resolve | 0.395 | 0.811 |
| large | prescan | 0.197 | 0.299 |
| large | prepare | 0.416 | 0.431 |
| large | layout | 0.009 | 0.010 |
| large | finalize | 0.330 | 0.362 |
| large | copy | 0.498 | 0.603 |
| large | relocate | 0.322 | 0.520 |
| large | write | 0.340 | 0.494 |
| large | total | 5.813 | 7.894 |
