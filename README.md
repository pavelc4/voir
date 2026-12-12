# Voir

A Rust library project for observing Android workloads through eBPF.

`voir::Target::process(pid)` validates a positive process ID and returns
`voir::Error::InvalidProcessId(pid)` for zero or negative values. It does not
check process existence or attachment permissions. `Target::pid()` returns the
validated ID. Target/configuration validation uses only the standard library.

`voir::SessionConfig::new(target)` selects 128 threads, a 2 MiB ring buffer,
and two seconds of retained history. The `with_max_threads`,
`with_ring_buffer_bytes`, and `with_retention` methods validate numeric limits
and return typed errors with rejected values. Device page-size compatibility,
resource allocation, and collector support are not checked by configuration.
The defaults are initial settings, not measured capacities.

Collectors and the Mio event loop remain pending. The build script is present;
it does not compile an eBPF program yet.

The internal `voir-wire` workspace crate defines version-one little-endian
scheduler/lifecycle records. A private decoder validates their bytes before
constructing observation values. Wire types and decoded records are not public
`voir` APIs, and no live collector produces them yet. See the wire crate's
rustdoc for field and clock semantics.

Host development checks:

```sh
cargo fmt --all -- --check
cargo test --locked --offline
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
python3 .cargo/test-adb-runner.py
```

`cargo test` includes both default workspace members. After changing dependency
versions, run `cargo fetch --locked` before the offline checks. Decode allocation
testing uses a separate optimized process and host-only DHAT dependency:

```sh
RUSTFLAGS="--cfg voir_dhat" cargo test -p voir --lib --release --locked --offline backend::decoder::memory:: -- --test-threads=1
```

The decoder tests include exhaustive single-byte mutations and deterministic
random input. These bounded smoke tests do not claim coverage-guided fuzzing.
DHAT measures the userspace decoder, not kernel maps or ring-buffer memory.

Native tests require a physical Android arm64 device, adb, Python 3, an installed
Rust `aarch64-linux-android` target, and an Android NDK. Select the NDK path for
your machine and export its linker explicitly; the repository does not set a
default build target or an absolute NDK path:

```sh
export ANDROID_NDK_HOME=/path/to/android-ndk
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang"
export ANDROID_SERIAL=dc9358e0
export VOIR_ANDROID_DEVICE=marble
cargo test --workspace --target aarch64-linux-android --lib --tests --locked --offline -- --test-threads=1
```

The Cargo runner verifies device identity and `su` access, then checks UID 0 in
the context launching each test. It deploys into a unique temporary directory,
preserves arguments and exit status, and removes only its own files. Missing
hardware/root, emulator targets, incomplete status, and suites with no executed
tests fail. The runner is for libtest binaries; it does not run examples.
Root execution does not establish BPF loading or attachment support.
