Tested on IDA Pro 9.1, Python 3.14, Linux. IDA Pro 9+ and Python 3.12+ should also work, but older versions are not guaranteed.

Preparations:

1. [Finish environment setup](https://github.com/AtlasPlusPlus/env_setup).
1. Prepare IDA Pro. Edit `IDA_PATH` in `config.py`, and run `python config.py` to create work folders.
1. Install Python repirements. NOTE: the androguard package must use `dev` branch of our [fixed version](https://github.com/ChongChengAC/androguard/tree/dev) until all PRs are merged by upstream.

Run:

1. Put the target APK at `APK_PATH`.

2. Run NativeAnalyzer first and then JavaAnalyzer.
   ```shell
   cd .. # change directory to parent dir of Atlas++
   python -m Atlas-plusplus.NativeAnalyzer <apkname> [-l <lib>] # see `-h`
   python -m Atlas-plusplus.JavaAnalyzer <apkname> # see `-h`
   ```

### Semantic hints

JavaAnalyzer enables the `path`, `size`, and `array-len` semantic hints by
default. Use the single `--semantics` option to configure them:

```shell
# Default behavior: enable every semantic hint.
python -m Atlas-plusplus.JavaAnalyzer <apkname> --semantics all

# Disable every semantic hint.
python -m Atlas-plusplus.JavaAnalyzer <apkname> --semantics none

# Disable only path semantics.
python -m Atlas-plusplus.JavaAnalyzer <apkname> --semantics all,-path

# Enable exactly path and array-length semantics.
python -m Atlas-plusplus.JavaAnalyzer <apkname> --semantics path,array-len
```

The selected configuration is printed at startup. Generated variant directory
names also identify disabled hints, for example `0_all_on`, `1_path_off`, or
`2_path_off_size_off`.

Check `reproduce.txt` for reproduction.

### LibAFL QEMU fuzzing

Generated harnesses also support the LibAFL QEMU usermode driver. The input
contract is shared with the AFL++ path:

- the generated body is `run_one_input()`, reading the testcase through
  `atlas_read()`, which zero-fills truncated inputs deterministically;
- `fuzz_one_input()` is the AFL++ stdin entry, unchanged;
- `atlas_run_input(const uint8_t *, size_t)` is the LibAFL entry: the driver
  writes the testcase into guest memory and jumps there.

Each harness directory contains `libafl_fuzz.sh`, pre-filled with
`LD_LIBRARY_PATH` and the `--inst-lib` list for the instrumented target
libraries. Build the driver once, then run the script:

```shell
LIBAFL_DIR=/path/to/LibAFL ./tools/atlas_fuzz/build.sh
ATLAS_FUZZ_BIN=/path/to/atlas-fuzz ./libafl_fuzz.sh
```

See `tools/atlas_fuzz/README.md` for driver details and the current crash
recovery limitation.
