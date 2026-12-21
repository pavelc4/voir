use super::*;

struct Fixture {
    strings: Vec<u8>,
    types: Vec<u8>,
    count: u32,
}

impl Fixture {
    fn string(&mut self, value: &str) -> u32 {
        let offset = self.strings.len().try_into().unwrap();
        self.strings.extend_from_slice(value.as_bytes());
        self.strings.push(0);
        offset
    }

    fn ty(&mut self, name: &str, info: u32, value: u32, extra: &[u32]) -> u32 {
        let name = self.string(name);
        for word in [name, info, value].iter().chain(extra) {
            self.types.extend_from_slice(&word.to_le_bytes());
        }
        self.count += 1;
        self.count
    }

    fn bytes(self) -> Vec<u8> {
        let len = u32::try_from(self.types.len()).unwrap();
        let mut bytes = vec![0x9f, 0xeb, 1, 0];
        for value in [24, 0, len, len, self.strings.len().try_into().unwrap()] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend(self.types);
        bytes.extend(self.strings);
        bytes
    }
}

fn fixture(field_type: u32, bit_offset: u32, duplicate: bool, switch_state: u32) -> Vec<u8> {
    fixture_with_wake(
        (field_type, bit_offset, duplicate, switch_state),
        (4, 64, 6),
    )
}

fn fixture_with_wake(
    (field_type, bit_offset, duplicate, switch_state): (u32, u32, bool, u32),
    (cpu_type, cpu_offset, wake_task): (u32, u32, u32),
) -> Vec<u8> {
    let mut f = Fixture {
        strings: vec![0],
        types: vec![],
        count: 0,
    };
    assert_eq!(f.ty("int", 1 << 24, 4, &[(1 << 24) | 32]), 1);
    assert_eq!(f.ty("u64", 1 << 24, 8, &[64]), 2);
    assert_eq!(f.ty("bool", 1 << 24, 1, &[(4 << 24) | 8]), 3);
    assert_eq!(f.ty("unsigned int", 1 << 24, 4, &[32]), 4);
    assert_eq!(f.ty("", 2 << 24, 0, &[]), 5);
    assert_eq!(f.ty("", 2 << 24, 7, &[]), 6);
    let mut fields = Vec::new();
    for (name, ty, offset) in [
        ("pid", field_type, bit_offset),
        ("tgid", 1, 32),
        ("start_boottime", 2, 64),
        ("group_leader", 6, 128),
        ("exit_state", 1, 192),
        ("thread_info", 8, 256),
    ] {
        fields.extend([f.string(name), ty, offset]);
    }
    if duplicate {
        fields.extend([f.string("pid"), 1, 0]);
    }
    let count = u32::try_from(fields.len() / 3).unwrap();
    assert_eq!(f.ty("task_struct", (4 << 24) | count, 48, &fields), 7);
    let cpu_name = f.string("cpu");
    assert_eq!(
        f.ty(
            "thread_info",
            (4 << 24) | 1,
            16,
            &[cpu_name, cpu_type, cpu_offset]
        ),
        8
    );
    for (name, params) in [
        ("btf_trace_sched_switch", vec![5, 3, 6, 6, switch_state]),
        ("btf_trace_sched_process_fork", vec![5, 6, 6]),
        ("btf_trace_sched_process_exit", vec![5, 6]),
        ("btf_trace_sched_wakeup", vec![5, wake_task]),
        ("btf_trace_sched_wakeup_new", vec![5, wake_task]),
        ("btf_trace_sched_waking", vec![5, wake_task]),
    ] {
        let params: Vec<u32> = params.into_iter().flat_map(|ty| [0, ty]).collect();
        let id = f.ty(
            "",
            (13 << 24) | u32::try_from(params.len() / 2).unwrap(),
            0,
            &params,
        );
        let pointer = f.ty("", 2 << 24, id, &[]);
        f.ty(name, 8 << 24, pointer, &[]);
    }
    f.bytes()
}

#[test]
fn task_fields_and_raw_hook_prototypes_are_checked_together() {
    assert_eq!(
        validate(&fixture(1, 0, false, 4)).unwrap(),
        [0, 4, 8, 16, 24, 40]
    );
}

#[test]
fn reject_bad_type_boundaries_and_references() {
    let bytes = fixture(1, 0, false, 4);
    let type_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    for (offset, value) in [
        (12, type_len - 4),
        (16, type_len - 4),
        (28, 31 << 24),
        (28, 1 << 24 | 1),
        (24 + 4 * 16 + 12 + 8, u32::MAX),
        (24 + 4 * 16 + 12 + 4, 8 << 24),
    ] {
        let mut malformed = bytes.clone();
        malformed[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert!(
            validate(&malformed).is_err(),
            "offset {offset}, value {value}"
        );
    }
}

#[test]
fn qualified_pid_type_must_resolve_to_a_whole_signed_integer() {
    let mut bytes = fixture(27, 0, false, 4);
    let type_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let end = 24 + usize::try_from(type_len).unwrap();
    bytes.splice(
        end..end,
        [0u32, 10 << 24, 1].into_iter().flat_map(u32::to_le_bytes),
    );
    bytes[12..16].copy_from_slice(&(type_len + 12).to_le_bytes());
    bytes[16..20].copy_from_slice(&(type_len + 12).to_le_bytes());
    assert_eq!(validate(&bytes).unwrap(), [0, 4, 8, 16, 24, 40]);
    bytes[end + 8..end + 12].copy_from_slice(&27u32.to_le_bytes());
    assert!(validate(&bytes).is_err());
}

#[test]
fn duplicate_struct_names_do_not_override_the_type_used_by_hooks() {
    let mut bytes = fixture(1, 0, false, 4);
    let type_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    let strings = 24 + usize::try_from(type_len).unwrap();
    let name = u32::try_from(
        bytes[strings..]
            .windows(12)
            .position(|part| part == b"task_struct\0")
            .unwrap(),
    )
    .unwrap();
    let extra: Vec<_> = [name, 4 << 24, 8]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    bytes.splice(strings..strings, extra);
    bytes[12..16].copy_from_slice(&(type_len + 12).to_le_bytes());
    bytes[16..20].copy_from_slice(&(type_len + 12).to_le_bytes());
    assert_eq!(validate(&bytes).unwrap(), [0, 4, 8, 16, 24, 40]);
}

#[test]
fn wake_hooks_and_the_nested_cpu_field_must_match_the_verified_abi() {
    for cpu in [
        (1, 64, 6),
        (2, 64, 6),
        (6, 64, 6),
        (4, 8, 6),
        (4, 128, 6),
        (4, 64, 1),
        (4, 64, 5),
    ] {
        assert!(validate(&fixture_with_wake((1, 0, false, 4), cpu)).is_err());
    }
    for name in [
        "btf_trace_sched_waking",
        "btf_trace_sched_wakeup",
        "btf_trace_sched_wakeup_new",
        "thread_info",
        "cpu",
    ] {
        let mut bytes = fixture(1, 0, false, 4);
        let start = bytes
            .windows(name.len())
            .position(|part| part == name.as_bytes())
            .unwrap();
        bytes[start] = b'X';
        assert!(validate(&bytes).is_err(), "missing {name}");
    }
}

#[test]
fn wrong_types_offsets_duplicates_and_raw_abi_are_rejected() {
    for bytes in [
        fixture(2, 0, false, 4),
        fixture(1, 8, false, 4),
        fixture(1, 384, false, 4),
        fixture(1, 0, true, 4),
        fixture(1, 0, false, 1),
        fixture(1, 0, false, 6),
    ] {
        assert!(validate(&bytes).is_err());
    }
    let bytes = fixture(1, 0, false, 4);
    for offset in (4..24).step_by(4) {
        let mut overflow = bytes.clone();
        overflow[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(validate(&overflow).is_err());
    }
    for len in 0..bytes.len() {
        assert!(validate(&bytes[..len]).is_err(), "prefix {len}");
    }
    let mut wrong_endian = bytes;
    wrong_endian.swap(0, 1);
    assert!(validate(&wrong_endian).is_err());
}
