# Voir

A Rust library project for observing Android workloads through eBPF.

This repository currently contains the Cargo scaffold. Collectors, the Mio
event loop, and public APIs will be implemented incrementally. The build script
is present; it does not compile an eBPF program yet.

Host development checks:

```sh
cargo build
cargo test
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
```
