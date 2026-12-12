# Voir

A Rust library project for observing Android workloads through eBPF.

`voir::Target::process(pid)` validates a positive process ID and returns
`voir::Error::InvalidProcessId(pid)` for zero or negative values. It does not
check process existence or attachment permissions. `Target::pid()` returns the
validated ID. This portable API has no dependencies.

`voir::SessionConfig::new(target)` selects 128 threads, a 2 MiB ring buffer,
and two seconds of retained history. The `with_max_threads`,
`with_ring_buffer_bytes`, and `with_retention` methods validate numeric limits
and return typed errors with rejected values. Device page-size compatibility,
resource allocation, and collector support are not checked by configuration.
The defaults are initial settings, not measured capacities.

Collectors and the Mio event loop remain pending. The build script is present;
it does not compile an eBPF program yet.

Host development checks:

```sh
cargo fmt --all -- --check
cargo test --locked --offline
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
```
