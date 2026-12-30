# Phase profiling with TLD_PROFILE

`TLD_PROFILE=1 tld @rsp` prints one line per link phase to stderr, in link
order. A value of `0` (or unset) disables it; any other non-empty value turns
it on.

```
tld-phase map         123.456 ms  flt 1234
tld-phase parse        12.345 ms  flt 12
tld-phase resolve     234.567 ms  flt 123
tld-phase gc           34.567 ms  flt 12
tld-phase merge        45.678 ms  flt 34
tld-phase reloc       567.890 ms  flt 456
tld-phase write        12.345 ms  flt 0
tld-phase close       123.456 ms  flt 123
tld-phase committed 12345.678 ms  flt 5678
```

The first column after `tld-phase` is the phase name, the second is the wall
time since the previous phase boundary (milliseconds, `CLOCK_MONOTONIC`), and
`flt` is the minor page-fault delta (`getrusage(RUSAGE_SELF).ru_minflt`) for
the same window. `committed` is the whole in-link time from the first input
mapping to the end of `close`, and its `flt` is the total fault count for the
link; it is not a delta, so the eight phase timers sum to it.

## Phase boundaries

These names are the only phase names the profiler emits, so every thread
reports the same breakdown. Each one ends where the next begins.

| Phase | Starts | Ends after |
|---|---|---|
| `map` | input path resolution | inputs mapped and the pending input list (plus LTO preprocessing) built |
| `parse` | first ELF parse | every input parsed and the target machine checked |
| `resolve` | symbol registration | symbol finalization, linker-script symbols and required-symbol checks |
| `gc` | `gc_sections` | `--gc-sections` marking, zero-to-bss conversion and the undefined-symbol check |
| `merge` | `merge_sections` | mergeable-section (SHF_MERGE) merging |
| `reloc` | `reloc_prescan` | prescan, layout, symbol address finalization, output buffer fill, and relocation application |
| `write` | `link_write` | ELF/program/section headers emitted into the output buffer |
| `close` | `flush_outbuf` | output flushed and closed, repro/dependency/map output written, stats printed |
| `committed` | profiler start | the `close` boundary (total link time) |

## Measuring consistently

Run one link at a time on beasted, under the shared heavy-job slot, and take
the median of several runs after a warmup:

```sh
cd ~/.capy/work/mold-bench/suite/bench/firefox-release
flock -w 1800 /tmp/capy-heavy.lock nice -n 10 \
    env TLD_PROFILE=1 /path/to/tld @rsp 2>/tmp/tld-firefox.prof
grep '^tld-phase ' /tmp/tld-firefox.prof
```

Use the suite's own `@rsp` unchanged and do not add `--no-fork` (that is the
mold-only flag). Quote the machine load average and the run count with any
timing; phase times move with load and with filesystem page cache, so compare
only runs taken under the same conditions.

Relocatable (`-r`) links emit the same nine phases in the same order; `gc` and
`merge` do no work there, and the whole relocatable image build is counted in
`reloc`.
