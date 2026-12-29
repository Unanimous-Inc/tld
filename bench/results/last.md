# tld benchmark (on beasted, loadavg 9.62 7.07 6.56 7/2524 868292)

| corpus | linker | median ms | min ms | reps | vs mold |
|---|---|---:|---:|---:|---:|
| small | tld | 12.28 | 4.03 | 11 | 0.28x |
| small | lld | 51.46 | 24.04 | 11 | 1.15x |
| small | mold | 44.61 | 25.41 | 11 | 1.00x |
| small | gold | 19.74 | 16.12 | 11 | 0.44x |
| small | bfd | 30.98 | 22.71 | 11 | 0.69x |
