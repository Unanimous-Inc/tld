# PGO profile pipeline

The default build (`make`, `PGO=1`) produces the release binary from a
profile-guided build. The profile is generated fresh on every build; nothing is
cached between runs.

## Stages

1. `build/pgo/` and `build/pgo/profile/` are deleted and recreated, so a
   profile left by an interrupted build can never be merged into the next one.
2. An instrumented `build/pgo/tld` is compiled with
   `-fprofile-generate=$(CURDIR)/build/pgo/profile`. With GCC the compile also
   passes `-fprofile-update=atomic`.
3. The instrumented binary is copied to `tld` and the training command runs:
   `PGO_TRAIN` (default `bash tests/run.sh >/dev/null`) with `PGO_TRAIN_ENV`
   (default `TLD_WORKERS=1`) in its environment.
4. The profile is checked for output (`.gcda` files for GCC, `.profraw` for
   Clang) and, for Clang, merged by `llvm-profdata` into
   `build/pgo/profile/default.profdata`.
5. The final binary is compiled with `-fprofile-use` over the same
   `build/pgo/tld` output path, because GCC matches the `.gcda` names to that
   path. The result is copied to `tld`.

If training leaves no profile files, or the `-fprofile-use` compile is rejected
because the profile data is inconsistent, the build logs a warning naming the
reason and rebuilds that stage with PGO disabled. It never fails out of a
profile problem, and it never falls back silently.

## Why training is single-threaded

`TLD_WORKERS` is an upper bound on the worker pool, applied after command-line
thread options, so `TLD_WORKERS=1` forces a single participating thread even
for links that pass `--threads N`. The environment uses it during PGO training
only; normal `make test` runs keep the default pool.

GCC's profile runtime is not safe for concurrent top-N value profiles. Its own
`libgcov-profiler.c` says the `*_atomic` value profiler only updates the total
execution counter atomically; the value buckets and the linked list of tracked
values are updated without a lock, and `-fprofile-update=atomic` is documented
as best-effort. `tld` runs ELF parsing, symbol registration, layout, GC and
relocation through its worker pool, so on a multi-core runner two threads parse
objects at once and update the same `input.c` divmod value profile. That
produces a `.gcda` whose value-profile buckets disagree with the basic-block
count, which GCC reports at `-fprofile-use` time as:

```
error: corrupted value profile: divmod profile counter (...) inconsistent with basic-block count (...)
```

or as a flow-inconsistency/profile-counter error. Training with a single
thread makes every counter update sequential and the profile deterministic.
The final build still runs multithreaded; only the training run is constrained.

## Training on real workloads

`PGO_TRAIN` can point at real links instead of the test suite:

```sh
make PGO_TRAIN="bash bench/pgo-train.sh /path/to/firefox-release /path/to/clang-release"
```

`bench/pgo-train.sh` links each workload once with the instrumented linker.
`PGO_TRAIN_ENV` can be overridden on the make command line for those runs; keep
`TLD_WORKERS=1` unless the workload cannot be linked single-threaded.

## Inspecting the profile

`gcov-dump -l build/pgo/profile/*.gcda` prints the raw counters and value
profiles. For Clang, `llvm-profdata show build/pgo/profile/default.profdata`
shows the merged profile. `make clean` removes `build/pgo` along with the
object files and binary.
