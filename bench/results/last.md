# tld benchmark (on beasted, loadavg 8.67 11.33 11.20 9/2286 675674)

| corpus | linker | median ms | min ms | reps | vs mold |
|---|---|---:|---:|---:|---:|
| small | tld | 3.47 | 2.74 | 5 | - |
| small | lld | - | - | - | output mismatch |
| small | mold | - | - | - | output mismatch |
| small | gold | - | - | - | output mismatch |
| small | bfd | - | - | - | output mismatch |
| medium | tld | 23.95 | 10.08 | 5 | 0.75x |
| medium | lld | 57.69 | 47.88 | 5 | 1.80x |
| medium | mold | 32.09 | 26.68 | 5 | 1.00x |
| medium | gold | 42.96 | 34.50 | 5 | 1.34x |
| medium | bfd | 69.14 | 48.68 | 5 | 2.15x |
| large | tld | 44.27 | 24.53 | 5 | 1.84x |
| large | lld | 55.01 | 47.55 | 5 | 2.29x |
| large | mold | 24.00 | 21.29 | 5 | 1.00x |
| large | gold | 33.18 | 32.31 | 5 | 1.38x |
| large | bfd | 77.33 | 74.87 | 5 | 3.22x |
