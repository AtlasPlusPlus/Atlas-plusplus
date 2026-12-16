# atlas-fuzz (LibAFL QEMU driver)

Driver used by the generated `libafl_fuzz.sh` scripts. It runs the generated
harness (`./main`) under `libafl_qemu` usermode for aarch64, with:

- a breakpoint at `atlas_run_input` so the JVM / mock runtime initialises once;
- per-execution register reset and input injection into guest memory;
- edge coverage restricted to the target libraries via `--inst-lib`;
- queue/crash corpora, snapshot module and a restarting event manager.

## Build

```shell
git clone --branch 0.16.1 https://github.com/AFLplusplus/LibAFL.git
LIBAFL_DIR=$PWD/LibAFL ./tools/atlas_fuzz/build.sh
```

Rust 1.93+ (rustup stable) is required. The first build also clones and builds
the QEMU bridge, which takes a while.

## Run

Generated harnesses ship a `libafl_fuzz.sh`:

```shell
ATLAS_FUZZ_BIN=/path/to/atlas-fuzz ./libafl_fuzz.sh
```

or directly:

```shell
ATLAS_LIBAFL=1 ATLAS_FORCE_DFL=1 \
  atlas-fuzz -i in -o out -t 5000 \
  --inst-lib libFoo.so --inst-lib libBar.so \
  -- ./main
```

`--inst-lib` is repeatable and matches loaded mappings by path suffix. Without
it the whole address space is instrumented.

`ATLAS_FORCE_DFL=1` makes the guest use default signal handling after
initialisation, so target crashes are reported as crashes instead of being
swallowed by Android's `debuggerd` handler (it must be set after init, which the
driver does).

## Known limitation

After the first recovered crash QEMU can hit a host-side fault; the driver then
exits. `atlas-fuzz-loop.sh` restarts it and keeps the on-disk corpus, which is
the current workaround until a proper snapshot reset is implemented.
