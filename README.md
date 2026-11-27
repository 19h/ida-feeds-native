# IDA Feeds (Native)

A C++23 FLIRT signature manager for IDA. It indexes existing FLIRT signature
collections in parallel, probes signatures against isolated copies of the
current IDB, and applies selected signatures. It can also generate signatures
from Rust standard library archives.

## Platform support

| Host running IDA | Architecture | Plugin | Default per-user directory |
| --- | --- | --- | --- |
| macOS | x86-64, ARM64 | `ida_feeds_native.dylib` | `~/.idapro/` |
| Linux | x86-64, ARM64 | `ida_feeds_native.so` | `~/.idapro/` |
| Windows | x86-64, ARM64 | `ida_feeds_native.dll` | `%APPDATA%\Hex-Rays\IDA Pro\` |

The host platform determines where the plugin can run. The IDB and signature
catalog may target other platforms. Hex-Rays provides IDA installers and the C++
SDK for macOS, Linux, and Windows. See the [IDA installation guide](https://docs.hex-rays.com/getting-started/install-ida)
and [Hex-Rays C++ SDK](https://github.com/HexRaysSA/ida-sdk).

## Install a GitHub release

Download the ZIP for your IDA host and architecture from
[GitHub Releases](https://github.com/19h/ida-feeds-native/releases), then install it
with [HCLI](https://hcli.docs.hex-rays.com/user-guide/plugin-manager/).

```sh
hcli plugin install ./ida-feeds-macos-arm64.zip
```

Once the release appears in the
[community plugin index](https://hcli.docs.hex-rays.com/reference/packaging-your-existing-plugin/),
you can also install it by name with `hcli plugin install ida-feeds-native`.

For a manual install, extract the ZIP's `ida-feeds-native/` directory into the
active IDA profile's `plugins/` directory. Keep the plugin and the bundled
worker together. The release manifest specifies the compatible IDA version.
If migrating from a manual build, remove the old loose plugin binary before
restarting IDA so it loads a single copy.

## Native build and install

Use CMake 3.25 or newer and a C++23-capable compiler. A matching licensed
IDA installation provides the runtime. CMake downloads the pinned public IDA
9.5 SDK by default. For offline builds or another IDA version, set `IDA_SDK`
to a standalone SDK checkout or extracted SDK archive.

### macOS and Linux

On macOS, CMake looks for the matching app in `/Applications` and
`~/Applications`. Set `IDA_APP` for a custom app location. On Linux, set
`IDA_BIN` to the installed IDA directory to link to its runtime libraries
and configure the worker's runtime search path. With `IDA_BIN` unset,
Linux builds use the public SDK link libraries.

```sh
make install -j
make test
make clean
```

### Windows

Install Visual Studio C++ build tools for the architecture of your IDA
installation. Use `-A x64` for x86-64 or `-A ARM64` for ARM64. Select a
separate build directory for each architecture.

```powershell
cmake -S . -B build/native-arm64 -A ARM64
cmake --build build/native-arm64 --config Release --parallel
ctest --test-dir build/native-arm64 -C Release --output-on-failure
cmake --install build/native-arm64 --config Release
```

All native installs place the plugin and its `ida-feeds-support/` directory
under `plugins/` in the default per-user directory. Keep both items together.
Set `IDA_PLUGIN_DIR` to override the destination, for example when using a
custom `IDAUSR` profile.

## Build release packages locally

| Target | Make target | Output |
| --- | --- | --- |
| Linux x86-64 | `pkg-linux-x64` | `build/packages/linux-x64/ida-feeds-linux-x64.tar.gz` |
| Linux ARM64 | `pkg-linux-arm64` | `build/packages/linux-arm64/ida-feeds-linux-arm64.tar.gz` |
| Windows x86-64 | `pkg-windows-x64` | `build/packages/windows-x64/ida-feeds-windows-x64.zip` |
| Windows ARM64 | `pkg-windows-arm64` | `build/packages/windows-arm64/ida-feeds-windows-arm64.zip` |

Linux package targets use Docker with Debian 12 and run the core tests inside
the target userspace. Docker must be able to run the selected platform
(`linux/amd64` or `linux/arm64`). The packaged binaries require glibc 2.34
and a libstdc++ providing `GLIBCXX_3.4.29`. Use `make pkg-linux` for both.

Windows package targets use LLVM, Ninja, and the Microsoft C++ and Windows SDK
libraries. Set `XWIN_ROOT` to the directory containing the `crt/` and `sdk/`
trees produced by `xwin splat`, or provide a CMake toolchain through
`WINDOWS_TOOLCHAIN_FILE`. With both variables unset, the target obtains a
toolchain from `cargo xwin`. Use `make pkg-windows` for both architectures
with an xwin tree containing both sets of libraries. Run the Windows core tests
on a Windows host.

```sh
make pkg-linux
make pkg-windows XWIN_ROOT=/path/to/splat
```

Each archive contains a `plugins/` tree. Extract that tree into the IDA
per-user directory on the target machine. The packages require a matching IDA
installation on that machine.

## Continuous integration and releases

GitHub Actions builds and tests all six OS and architecture combinations on
pull requests, branch pushes, and tagged builds. Linux uses Debian 12
containers for the same library baseline as local packages. Each release ZIP
contains one architecture and an HCLI manifest. CI validates the complete set
of ZIPs and publishes it with `SHA256SUMS` when a pushed tag matches the version
in `ida-plugin.json`, for example `v1.0.0`.

Use `HCLI_PACKAGE=ON` with the Linux and Windows Make targets to create
the same type of release ZIP locally under `build/release/`. On macOS, use
the matching `macos-arm64` or `macos-x64` target with CMake and Ninja.

```sh
cmake -DHCLI_PACKAGE=ON -DPACKAGE_TARGET=macos-arm64 \
    -DBUILD_ROOT=build/release -P cmake/Package.cmake
```

## Use in IDA

Open an IDB in a new IDA process and select **Edit > Plugins > IDA Feeds
(Native)** or press **Ctrl+Shift+F9**. The FLIRT Signatures window also exposes
**Open IDA Feeds (Native)** in its context menu.

The catalog searches the `sig/` subdirectory of the default per-user directory
recursively. If IDA is launched with `IDAUSR`, it uses that profile's
`sig/` subdirectory.
Use the catalog's context menu to select another directory, rescan, set probe
concurrency, show matches only, or cancel a background job. The chooser supports
IDA's built-in column sorting, multi-selection, and quick filtering.

- **Probe selected signatures** tests each selection against the same IDB
  snapshot. **Recognized** reports IDA's recognized-module count. **Functions**
  counts unique addresses reported by IDA's match callback. Enter opens the
  selected result. Enter again on a matched address jumps to it. Repeated
  probes reuse successful results for the current database revision and
  unchanged signature files. The Output window reports how many selected
  signatures will be probed, reused, or skipped because IDA has already applied
  or queued them or because they are startup signatures. **Applied** means IDA
  finished processing that signature and can accompany a recognized count of
  zero. Rescanning the signature directory clears the probe results.
- **Apply covering signatures** chooses a smaller set of signatures that
  collectively reported every distinct address-and-name match in the selected
  current probes. It keeps the earliest signature for addresses with competing
  names and favors cheaper signatures for the remaining matches. IDA applies
  the chosen files in selection order at probed addresses.
  Omitting overlapping signatures can change the final names and signature
  attribution. Use **Apply probed matches (fast)** to try every signature with
  current probe addresses.
- **Apply probed matches (fast)** gives IDA the module candidate addresses
  observed during probing. IDA still matches and applies the original
  signatures in order. This mode skips signatures without current probe
  addresses, including stale, failed, and unprobed selections. Names and
  references established during the batch can make new addresses match.
  Use a scan action to search for those addresses.
- **Apply selected signatures** queues the selection in one action. It skips
  successful zero-match probes while the database revision and signature file
  metadata still match the probe. IDA scans the remaining signatures in queue
  order. The apply dialog shows live progress. **Cancel** removes signatures
  still waiting in this batch. The signature already in progress may finish.
- **Apply selected signatures (full scan)** bypasses the probe cache. Use it
  when one signature may unlock matches in another through names or references.
  All apply actions support IDA's Undo when undo is enabled for the database.
- **Generate Rust signature** detects embedded compiler identity when present and
  preselects the detected release and inferred target when available. The version
  dropdown refreshes from the [Rust distribution index](https://static.rust-lang.org/manifests.txt)
  and lists stable releases, current `nightly` and `beta` channels, and dated
  nightlies and betas. If the index is unavailable, it falls back to the last
  fetched list or the bundled stable tags. You can also enter an exact version
  or a channel date such as `nightly-2026-11-26`. After you choose a version,
  the target dropdown lists the `rust-std` archives advertised by its manifest
  that have a corresponding FLAIR parser. IDA Feeds downloads the selected
  `rust-std` archive for the selected version and target, checks its SHA-256
  against the distribution manifest, invokes FLAIR, and publishes the compressed
  signature under `rust/` in the active catalog. Set `IDA_FEEDS_FLAIR` for a
  custom FLAIR tools directory.

## Command line

The worker uses the installed IDA runtime. When invoking a release worker
directly, add the IDA runtime directory to the search path below. The plugin
configures this path for workers it launches.

| Host | Environment variable | Directory to add |
| --- | --- | --- |
| macOS | `DYLD_LIBRARY_PATH` | The IDA app's `Contents/MacOS/` |
| Linux | `LD_LIBRARY_PATH` | The directory containing `libidalib.so` |
| Windows | `PATH` | The directory containing `idalib.dll` |

```sh
worker="$HOME/.idapro/plugins/ida-feeds-support/ida-feeds-worker"
"$worker" scan
"$worker" scan /path/to/signatures
"$worker" probe /path/to/database.i64 /path/to/signatures 4
"$worker" rust 1.77.2 aarch64-apple-darwin /path/to/flair "$HOME/.idapro/sig/rust"
```

For a release ZIP installed through HCLI, the worker is one level deeper under
`plugins/ida-feeds-native/ida-feeds-support/`. On Windows the filename ends in
`.exe`. On Unix, Feeds restores the worker's owner execute bit before its first
GUI probe if HCLI omitted it. To run the worker directly before then, use
`chmod u+x "$worker"`.

`probe` accepts a single signature or a directory. A record reports the path,
recognized-module count, error, and matched addresses and names. A failed probe
has a module count of `-1`, and a batch with a failed item exits nonzero.
Set `IDA_FEEDS_FRESH_PROBE=1` to reopen the database for every signature when
auditing the results against fresh IDALib state.

## Implementation

`catalog` performs cycle-safe discovery and bounded parallel header reads.
`catalog_model` owns the filtered rows, path labels, and probe cache. `ida`
owns FLIRT calls and match hooks. `ida_apply` controls the application queue,
progress dialog, and cancellation. `process` owns subprocess launch, cancellation,
timeouts, and reaping. `probe` and `worker` coordinate private snapshots and
result publication. `rust` handles compiler detection, release resolution, and
FLAIR. `platform` handles native paths, defaults, hashing, and snapshot
creation. `plugin` owns the IDA chooser, actions, and database lifecycle.

Catalog traversal and parsing take expected O(D + N) filesystem operations for
D directory entries and N distinct signature files, plus O(N log N) sorting.
Memory is O(D + N). The scanner reads at most 302 bytes per signature for
metadata. IDALib requires database calls on the initializing thread, so probe
concurrency uses up to sixteen processes. Each process opens a private snapshot,
then probes each signature inside an IDA undo transaction. A worker reopens
its snapshot for each remaining signature if IDA cannot create or validate
an undo checkpoint. It closes without saving. Snapshot creation uses an APFS
clone when available and otherwise copies the file. The supervisor publishes
probe progress, cancels and reaps subprocesses, and restarts a worker after an
isolated failure so later items can run.

On an Apple M4 Max with IDA 9.6, the installed command-line worker probed
4,504 signatures against a 77 MiB IDB in
30.9 s with 16 processes. The timing includes discovery, snapshot setup,
FLIRT matching, and result output. The catalog was already cached by the OS.
The GUI's bulk probe action completed the same catalog in 32.5 s, timed
from the action through snapshot creation and display of the last result.

Full FLIRT matching across a corpus depends on the chosen IDB and signatures.
See the [IDA C++ SDK](https://cpp.docs.hex-rays.com/index.html) and
[IDALib API](https://cpp.docs.hex-rays.com/idalib_8hpp.html).
