use object::{
    Architecture, Endianness, Object, ObjectKind, ObjectSection, ObjectSymbol, SectionKind,
    SymbolKind,
};
use std::{env, error::Error, fs, io, path::Path, process::Command};

pub const BPF_TOOLCHAIN: &str = "nightly-2026-11-16";
const LINKER_VERSION: &str = "bpf-linker 0.13.0";
const OBJECT_NAME: &str = "voir-ebpf.bpf.o";
pub const PROGRAMS: [(&str, &str); 6] = [
    ("raw_tp/sched_switch", "voir_sched_switch"),
    ("raw_tp/sched_process_fork", "voir_sched_fork"),
    ("raw_tp/sched_process_exit", "voir_sched_exit"),
    ("raw_tp/sched_wakeup", "voir_sched_wakeup"),
    ("raw_tp/sched_wakeup_new", "voir_sched_wakeup_new"),
    ("raw_tp/sched_waking", "voir_sched_waking"),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuildMode {
    Skip,
    Source,
    Bundled,
}

pub fn select_mode(
    enabled: bool,
    os: &str,
    arch: &str,
    endian: &str,
    source_exists: bool,
) -> BuildMode {
    if !enabled || os != "android" || arch != "aarch64" || endian != "little" {
        BuildMode::Skip
    } else if source_exists {
        BuildMode::Source
    } else {
        BuildMode::Bundled
    }
}

pub fn nested_command(root: &Path, out: &Path) -> Command {
    let mut command = Command::new("rustup");
    command
        .args([
            "run",
            BPF_TOOLCHAIN,
            "cargo",
            "build",
            "--release",
            "--locked",
            "--offline",
            "--bins",
            "-Zbuild-std=core",
        ])
        .arg("--manifest-path")
        .arg(root.join("ebpf/Cargo.toml"))
        .args(["--target", "bpfel-unknown-none", "--target-dir"])
        .arg(out.join("bpf-target"))
        .args([
            "--config",
            "target.bpfel-unknown-none.linker=\"bpf-linker\"",
        ])
        .current_dir(root.join("ebpf"));
    for (key, _) in env::vars_os() {
        let name = key.to_string_lossy();
        if name.starts_with("CARGO_TARGET_")
            || name.starts_with("CARGO_BUILD_")
            || name.starts_with("CARGO_PROFILE_")
        {
            command.env_remove(key);
        }
    }
    for key in [
        "CARGO",
        "RUSTC",
        "RUSTDOC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTC_LINKER",
        "RUSTFLAGS",
        "RUSTDOCFLAGS",
        "CARGO_ENCODED_RUSTDOCFLAGS",
        "RUSTUP_TOOLCHAIN",
        "RUSTC_BOOTSTRAP",
        "CARGO_MAKEFLAGS",
        "MAKEFLAGS",
        "MFLAGS",
    ] {
        command.env_remove(key);
    }
    command.env(
        "CARGO_ENCODED_RUSTFLAGS",
        "--cfg=bpf_target_arch=\"aarch64\"\u{1f}-Cdebuginfo=2\u{1f}-Clink-arg=--btf",
    );
    command
}

pub fn validate_object(bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let file = object::File::parse(bytes)?;
    if file.architecture() != Architecture::Bpf
        || !file.is_64()
        || file.endianness() != Endianness::Little
        || file.kind() != ObjectKind::Relocatable
    {
        return Err("expected a relocatable little-endian ELF64 BPF object".into());
    }
    for section in file.sections() {
        section.name()?;
        section.data()?;
    }
    for (name, size) in [(".data.epoch", 8), (".data.tgid", 4), (".data.offsets", 48)] {
        let mut sections = file.sections().filter(|s| s.name() == Ok(name));
        let section = sections
            .next()
            .ok_or_else(|| format!("missing {name} section"))?;
        let data = section.data()?;
        if sections.next().is_some() || data.len() != size || data.iter().any(|&byte| byte != 0) {
            return Err(format!("expected one zeroed {size}-byte {name} section").into());
        }
    }
    for (section_name, program) in PROGRAMS {
        let section = file
            .section_by_name(section_name)
            .ok_or_else(|| format!("missing {section_name} section"))?;
        let code = section.data()?;
        if section.kind() != SectionKind::Text || code.is_empty() || !code.len().is_multiple_of(8) {
            return Err(format!("{section_name} contains no complete BPF instructions").into());
        }
        if code
            .as_chunks::<8>()
            .0
            .iter()
            .any(|instruction| instruction[1] & 0x0f > 10 || instruction[1] >> 4 > 10)
        {
            return Err(format!("{section_name} contains an unsupported BPF register").into());
        }
        let symbol = file
            .symbols()
            .find(|symbol| symbol.name() == Ok(program))
            .ok_or_else(|| format!("missing {program} program"))?;
        if symbol.kind() != SymbolKind::Text
            || symbol.section_index() != Some(section.index())
            || symbol.size() == 0
            || !symbol.size().is_multiple_of(8)
            || symbol
                .address()
                .checked_add(symbol.size())
                .is_none_or(|end| end > section.size())
        {
            return Err(
                format!("{program} does not reference complete program instructions").into(),
            );
        }
    }
    Ok(())
}

pub fn prepare(root: &Path, out: &Path, mode: BuildMode) -> Result<(), Box<dyn Error>> {
    if mode == BuildMode::Skip {
        return Ok(());
    }
    let destination = out.join(OBJECT_NAME);
    match fs::remove_file(&destination) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let source = if mode == BuildMode::Source {
        for path in [
            "ebpf/Cargo.toml",
            "ebpf/Cargo.lock",
            "ebpf/rust-toolchain.toml",
            "ebpf/src/main.rs",
        ] {
            if !root.join(path).is_file() {
                return Err(format!(
                    "incomplete BPF sources: missing {path}; no bundled object was used"
                )
                .into());
            }
        }
        let version = Command::new("bpf-linker")
            .arg("--version")
            .output()
            .map_err(|error| {
                format!("run {LINKER_VERSION}; install it before building: {error}")
            })?;
        if !version.status.success()
            || String::from_utf8_lossy(&version.stdout).trim() != LINKER_VERSION
        {
            return Err(format!(
                "expected {LINKER_VERSION}, got {}",
                String::from_utf8_lossy(&version.stdout).trim()
            )
            .into());
        }
        let artifact = out.join("bpf-target/bpfel-unknown-none/release/voir-ebpf");
        match fs::remove_file(&artifact) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let status = nested_command(root, out)
            .status()
            .map_err(|error| format!("start isolated BPF build using {BPF_TOOLCHAIN}: {error}"))?;
        if !status.success() {
            return Err(format!(
                "isolated BPF source build failed: {status}; no bundled object was used"
            )
            .into());
        }
        artifact
    } else {
        root.join("assets").join(OBJECT_NAME)
    };
    let bytes = fs::read(&source)
        .map_err(|error| format!("read BPF object {}: {error}", source.display()))?;
    validate_object(&bytes)
        .map_err(|error| format!("invalid BPF object {}: {error}", source.display()))?;
    fs::write(destination, bytes)?;
    Ok(())
}
