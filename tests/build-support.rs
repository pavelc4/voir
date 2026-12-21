#[path = "../build_support.rs"]
mod support;

use object::write::{Object, Symbol, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, SectionKind, SymbolFlags, SymbolKind, SymbolScope,
};
use std::path::Path;
use support::{BuildMode, nested_command, select_mode, validate_object};

fn fixture(architecture: Architecture, endian: Endianness, code: &[u8], symbol: bool) -> Vec<u8> {
    let mut object = Object::new(BinaryFormat::Elf, architecture, endian);
    for (name, size) in [
        (".data.epoch", 8),
        (".data.tgid", 4),
        (".data.offsets", 8 * voir_wire::TASK_OFFSET_COUNT),
    ] {
        let section = object.add_section(Vec::new(), name.as_bytes().to_vec(), SectionKind::Data);
        object.append_section_data(section, &vec![0; size], 8);
    }
    for (name, program) in support::PROGRAMS {
        let section = object.add_section(Vec::new(), name.as_bytes().to_vec(), SectionKind::Text);
        object.append_section_data(section, code, 8);
        if symbol {
            object.add_symbol(Symbol {
                name: program.as_bytes().to_vec(),
                value: 0,
                size: code.len().try_into().unwrap(),
                kind: SymbolKind::Text,
                scope: SymbolScope::Linkage,
                weak: false,
                section: SymbolSection::Section(section),
                flags: SymbolFlags::None,
            });
        }
    }
    object.write().unwrap()
}

const CODE: &[u8] = &[0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0];

#[test]
fn only_enabled_little_endian_android_arm64_selects_a_bpf_build() {
    assert_eq!(
        select_mode(true, "android", "aarch64", "little", true),
        BuildMode::Source
    );
    assert_eq!(
        select_mode(true, "android", "aarch64", "little", false),
        BuildMode::Bundled
    );
    for (enabled, os, arch, endian) in [
        (false, "android", "aarch64", "little"),
        (true, "linux", "aarch64", "little"),
        (true, "android", "x86_64", "little"),
        (true, "android", "aarch64", "big"),
    ] {
        for source in [false, true] {
            assert_eq!(
                select_mode(enabled, os, arch, endian, source),
                BuildMode::Skip
            );
        }
    }
}

#[test]
fn an_elf_bpf_program_is_accepted_without_treating_it_as_load_evidence() {
    validate_object(&fixture(Architecture::Bpf, Endianness::Little, CODE, true)).unwrap();
}

#[test]
fn compiler_stack_arguments_using_r11_are_rejected_before_loading() {
    for register in [0x1b, 0xb1] {
        let mut code = CODE.to_vec();
        code[..8].copy_from_slice(&[0x7b, register, 0xf8, 0xff, 0, 0, 0, 0]);
        let error = validate_object(&fixture(Architecture::Bpf, Endianness::Little, &code, true))
            .unwrap_err();
        assert!(error.to_string().contains("unsupported BPF register"));
    }
}

#[test]
fn arbitrary_and_truncated_objects_are_rejected() {
    let bytes = fixture(Architecture::Bpf, Endianness::Little, CODE, true);
    assert!(validate_object(b"not an object").is_err());
    for len in 0..bytes.len() {
        assert!(validate_object(&bytes[..len]).is_err(), "length {len}");
    }
}

#[test]
fn wrong_machine_endian_kind_or_missing_program_is_rejected() {
    for (architecture, endian, code, symbol) in [
        (Architecture::Aarch64, Endianness::Little, CODE, true),
        (Architecture::Bpf, Endianness::Big, CODE, true),
        (Architecture::Bpf, Endianness::Little, &[][..], true),
        (Architecture::Bpf, Endianness::Little, &CODE[..7], true),
        (Architecture::Bpf, Endianness::Little, CODE, false),
    ] {
        assert!(validate_object(&fixture(architecture, endian, code, symbol)).is_err());
    }
    let mut executable = fixture(Architecture::Bpf, Endianness::Little, CODE, true);
    executable[16..18].copy_from_slice(&2_u16.to_le_bytes());
    assert!(validate_object(&executable).is_err());
}

#[test]
fn a_bundle_missing_a_required_hook_or_configuration_section_is_rejected() {
    let bytes = fixture(Architecture::Bpf, Endianness::Little, CODE, true);
    for name in support::PROGRAMS
        .into_iter()
        .flat_map(|(section, symbol)| [section, symbol])
        .chain([".data.epoch", ".data.tgid", ".data.offsets"])
    {
        let mut incomplete = bytes.clone();
        let terminated = format!("{name}\0");
        let start = incomplete
            .windows(terminated.len())
            .position(|part| part == terminated.as_bytes())
            .unwrap();
        incomplete[start] = b'X';
        assert!(
            validate_object(&incomplete)
                .unwrap_err()
                .to_string()
                .contains(name)
        );
    }
}

#[test]
fn a_bundle_cannot_enable_capture_before_activation() {
    use object::{Object as _, ObjectSection as _};

    let mut bytes = fixture(Architecture::Bpf, Endianness::Little, CODE, true);
    let file = object::File::parse(bytes.as_slice()).unwrap();
    let epoch = file.section_by_name(".data.epoch").unwrap();
    let (offset, _) = epoch.file_range().unwrap();
    bytes[usize::try_from(offset).unwrap()] = 1;
    assert!(
        validate_object(&bytes)
            .unwrap_err()
            .to_string()
            .contains(".data.epoch")
    );
}

#[test]
fn nested_build_uses_pinned_tools_and_an_isolated_output_directory() {
    let command = nested_command(Path::new("/source"), Path::new("/out"));
    let args: Vec<_> = command
        .get_args()
        .map(|arg| arg.to_str().unwrap())
        .collect();
    assert_eq!(command.get_program(), "rustup");
    assert_eq!(
        &args[..4],
        ["run", support::BPF_TOOLCHAIN, "cargo", "build"]
    );
    for pair in [
        ["--manifest-path", "/source/ebpf/Cargo.toml"],
        ["--target", "bpfel-unknown-none"],
        ["--target-dir", "/out/bpf-target"],
    ] {
        assert!(args.windows(2).any(|args| args == pair));
    }
    for arg in ["--release", "--locked", "--offline", "-Zbuild-std=core"] {
        assert!(args.contains(&arg));
    }
    for key in [
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "RUSTUP_TOOLCHAIN",
    ] {
        assert!(
            command
                .get_envs()
                .any(|(name, value)| name == key && value.is_none())
        );
    }
    let flags = command
        .get_envs()
        .find(|(key, _)| *key == "CARGO_ENCODED_RUSTFLAGS")
        .unwrap()
        .1
        .unwrap();
    assert_eq!(
        flags,
        "--cfg=bpf_target_arch=\"aarch64\"\u{1f}-Cdebuginfo=2\u{1f}-Clink-arg=--btf"
    );
}

#[test]
fn skipped_build_does_not_require_sources_tools_or_an_object() {
    support::prepare(
        Path::new("/missing-source"),
        Path::new("/missing-out"),
        BuildMode::Skip,
    )
    .unwrap();
}

#[test]
fn bundled_preparation_copies_only_a_validated_object_and_removes_stale_output() {
    let temporary = Temporary::new("bundled");
    let root = &temporary.0;
    let out = root.join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::create_dir(root.join("assets")).unwrap();
    let destination = out.join("voir-ebpf.bpf.o");
    let bundled = root.join("assets/voir-ebpf.bpf.o");
    std::fs::write(&destination, b"stale").unwrap();
    assert!(support::prepare(root, &out, BuildMode::Bundled).is_err());
    assert!(!destination.exists());
    std::fs::write(&bundled, b"not an object").unwrap();
    assert!(support::prepare(root, &out, BuildMode::Bundled).is_err());
    assert!(!destination.exists());
    let bytes = fixture(Architecture::Bpf, Endianness::Little, CODE, true);
    std::fs::write(bundled, &bytes).unwrap();
    support::prepare(root, &out, BuildMode::Bundled).unwrap();
    assert_eq!(std::fs::read(destination).unwrap(), bytes);
}

#[test]
fn incomplete_sources_fail_even_with_a_valid_bundle_present() {
    let temporary = Temporary::new("incomplete-source");
    let root = &temporary.0;
    let out = root.join("out");
    for directory in [&out, &root.join("ebpf"), &root.join("assets")] {
        std::fs::create_dir(directory).unwrap();
    }
    std::fs::write(
        root.join("assets/voir-ebpf.bpf.o"),
        fixture(Architecture::Bpf, Endianness::Little, CODE, true),
    )
    .unwrap();
    let destination = out.join("voir-ebpf.bpf.o");
    std::fs::write(&destination, b"stale").unwrap();
    assert!(support::prepare(root, &out, BuildMode::Source).is_err());
    assert!(!destination.exists());
}

struct Temporary(std::path::PathBuf);

impl Temporary {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("voir-build-{name}-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
