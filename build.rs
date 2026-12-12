mod build_support;

use std::{env, error::Error, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let root =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").ok_or("missing CARGO_MANIFEST_DIR")?);
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("missing OUT_DIR")?);
    let source_exists = root.join("ebpf").try_exists()?;
    for path in ["build.rs", "build_support.rs"] {
        println!("cargo::rerun-if-changed={path}");
    }
    if source_exists {
        println!("cargo::rerun-if-changed=ebpf");
        println!("cargo::rerun-if-changed=crates/voir-wire");
    } else {
        println!("cargo::rerun-if-changed=assets/voir-ebpf.bpf.o");
    }
    println!("cargo::rerun-if-env-changed=PATH");
    let mode = build_support::select_mode(
        env::var_os("CARGO_FEATURE_EBPF").is_some(),
        &env::var("CARGO_CFG_TARGET_OS")?,
        &env::var("CARGO_CFG_TARGET_ARCH")?,
        &env::var("CARGO_CFG_TARGET_ENDIAN")?,
        source_exists,
    );
    build_support::prepare(&root, &out, mode)
}
