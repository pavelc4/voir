use std::{error::Error, fmt};

use voir_wire::{
    TASK_CPU, TASK_EXIT_STATE, TASK_GROUP_LEADER, TASK_OFFSET_COUNT, TASK_PID, TASK_START,
    TASK_TGID,
};

#[derive(Debug)]
pub(super) struct UnsupportedBtf(&'static str);

impl fmt::Display for UnsupportedBtf {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "unsupported task/tracepoint BTF: {}", self.0)
    }
}

impl Error for UnsupportedBtf {}

type Result<T> = std::result::Result<T, UnsupportedBtf>;

fn word(bytes: &[u8], offset: usize) -> Result<u32> {
    bytes
        .get(offset..offset + 4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(UnsupportedBtf("truncated word"))
}

// Keep one offset per type. Materializing all of vmlinux's names and members
// costs tens of MiB even though the six hooks reach only a handful of types.
struct Btf<'a> {
    types: &'a [u8],
    strings: &'a [u8],
    offsets: Vec<u32>,
}

#[derive(Clone, Copy)]
struct Type<'a> {
    id: u32,
    name: u32,
    kind: u32,
    value: u32,
    payload: &'a [u8],
}

impl<'a> Btf<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.get(..4) != Some(&[0x9f, 0xeb, 1, 0]) || bytes.len() > 64 * 1024 * 1024 {
            return Err(UnsupportedBtf("little-endian BTF v1 header/size"));
        }
        let header = word(bytes, 4)?;
        let section = |at| {
            let start = header
                .checked_add(word(bytes, at)?)
                .ok_or(UnsupportedBtf("section offset"))?;
            let end = start
                .checked_add(word(bytes, at + 4)?)
                .ok_or(UnsupportedBtf("section length"))?;
            bytes
                .get(start as usize..end as usize)
                .ok_or(UnsupportedBtf("section bounds"))
        };
        let types = section(8)?;
        let strings = section(16)?;
        if header < 24
            || word(bytes, 8)? + word(bytes, 12)? > word(bytes, 16)?
            || strings.first() != Some(&0)
            || strings.last() != Some(&0)
        {
            return Err(UnsupportedBtf("type/string sections"));
        }

        let mut offsets = Vec::new();
        offsets
            .try_reserve_exact((types.len() / 12).min(0x000f_ffff))
            .map_err(|_| UnsupportedBtf("type index allocation"))?;
        let mut pos = 0;
        while pos < types.len() {
            let info = word(types, pos + 4)?;
            let kind = (info >> 24) & 31;
            let count = (info & 0xffff) as usize;
            if offsets.len() == 0x000f_ffff
                || info & 0x60ff_0000 != 0
                || word(types, pos)? as usize >= strings.len()
                || (info >> 31 != 0 && !matches!(kind, 4..=7 | 19))
            {
                return Err(UnsupportedBtf("type header"));
            }
            // Payload sizes from linux/btf.h, including kinds skipped during resolution.
            let extra = match kind {
                1 | 14 | 17 if count == 0 => 4,
                3 if count == 0 => 12,
                4 | 5 | 15 | 19 => 12 * count,
                6 | 13 => 8 * count,
                2 | 7..=11 | 16 | 18 if count == 0 => 0,
                12 if count <= 2 => 0,
                _ => return Err(UnsupportedBtf("type kind or length")),
            };
            offsets.push(u32::try_from(pos).map_err(|_| UnsupportedBtf("type offset"))?);
            pos += 12 + extra;
        }
        if pos != types.len() {
            return Err(UnsupportedBtf("truncated type"));
        }
        Ok(Self {
            types,
            strings,
            offsets,
        })
    }

    fn named(&self, offset: u32, name: &str) -> bool {
        self.strings
            .get(offset as usize..)
            .and_then(|s| s.strip_prefix(name.as_bytes()))
            .is_some_and(|tail| tail.first() == Some(&0))
    }

    fn resolve(&self, mut id: u32) -> Result<Type<'a>> {
        for _ in 0..32 {
            if id == 0 {
                return Ok(Type {
                    id,
                    name: 0,
                    kind: 0,
                    value: 0,
                    payload: &[],
                });
            }
            let index = id as usize - 1;
            let start = *self
                .offsets
                .get(index)
                .ok_or(UnsupportedBtf("type reference"))? as usize;
            let end = self
                .offsets
                .get(index + 1)
                .map_or(self.types.len(), |&n| n as usize);
            let kind = (word(self.types, start + 4)? >> 24) & 31;
            let value = word(self.types, start + 8)?;
            if matches!(kind, 8..=11 | 18) {
                id = value;
            } else {
                return Ok(Type {
                    id,
                    name: word(self.types, start)?,
                    kind,
                    value,
                    payload: &self.types[start + 12..end],
                });
            }
        }
        Err(UnsupportedBtf("cyclic or deep type reference"))
    }

    fn pointee(&self, id: u32) -> Result<Type<'a>> {
        let pointer = self.resolve(id)?;
        if pointer.kind != 2 {
            return Err(UnsupportedBtf("pointer type"));
        }
        self.resolve(pointer.value)
    }

    fn prototype(&self, name: &'static str) -> Result<&'a [u8]> {
        let mut found = None;
        for &offset in &self.offsets {
            let pos = offset as usize;
            if word(self.types, pos + 4)? == 8 << 24 && self.named(word(self.types, pos)?, name) {
                let proto = self.pointee(word(self.types, pos + 8)?)?;
                // btf_trace_* includes the callback's data argument, absent from raw args[].
                if found.is_some()
                    || proto.kind != 13
                    || proto.value != 0
                    || self.pointee(word(proto.payload, 4)?)?.id != 0
                {
                    return Err(UnsupportedBtf(name));
                }
                found = Some(&proto.payload[8..]);
            }
        }
        found.ok_or(UnsupportedBtf(name))
    }

    fn member(&self, owner: Type<'a>, name: &'static str) -> Result<(Type<'a>, u32)> {
        let mut found = None;
        for field in owner.payload.as_chunks::<12>().0 {
            if self.named(word(field, 0)?, name) {
                let ty = self.resolve(word(field, 4)?)?;
                let bits = word(field, 8)?;
                let offset = bits / 8;
                let size = if ty.kind == 2 { 8 } else { ty.value };
                if found.is_some()
                    || bits & 0xff00_0007 != 0
                    || offset.checked_add(size).is_none_or(|end| end > owner.value)
                {
                    return Err(UnsupportedBtf(name));
                }
                found = Some((ty, offset));
            }
        }
        found.ok_or(UnsupportedBtf(name))
    }
}

fn integer(ty: Type<'_>, size: u32, encoding: u32) -> bool {
    ty.kind == 1
        && ty.value == size
        && word(ty.payload, 0).is_ok_and(|bits| bits == (encoding << 24) | (size * 8))
}

pub(super) fn validate(bytes: &[u8]) -> Result<[u64; TASK_OFFSET_COUNT]> {
    let btf = Btf::parse(bytes)?;
    let switch = btf.prototype("btf_trace_sched_switch")?;
    // Several structs can share this name. Follow the actual switch prev argument.
    let task = btf.pointee(word(switch, 12)?)?;
    if task.kind != 4
        || !btf.named(task.name, "task_struct")
        || switch.len() != 32
        || !integer(btf.resolve(word(switch, 4)?)?, 1, 4)
        || btf.pointee(word(switch, 20)?)?.id != task.id
        || !integer(btf.resolve(word(switch, 28)?)?, 4, 0)
    {
        return Err(UnsupportedBtf("switch prototype"));
    }
    for (name, count) in [
        ("btf_trace_sched_process_fork", 2),
        ("btf_trace_sched_process_exit", 1),
        ("btf_trace_sched_wakeup", 1),
        ("btf_trace_sched_wakeup_new", 1),
        ("btf_trace_sched_waking", 1),
    ] {
        let params = btf.prototype(name)?;
        if params.len() != count * 8 {
            return Err(UnsupportedBtf(name));
        }
        for param in params.as_chunks::<8>().0 {
            if btf.pointee(word(param, 4)?)?.id != task.id {
                return Err(UnsupportedBtf(name));
            }
        }
    }

    let mut offsets = [0; TASK_OFFSET_COUNT];
    for (name, index, size, signed) in [
        ("pid", TASK_PID, 4, true),
        ("tgid", TASK_TGID, 4, true),
        ("start_boottime", TASK_START, 8, false),
        ("group_leader", TASK_GROUP_LEADER, 8, false),
        ("exit_state", TASK_EXIT_STATE, 4, true),
    ] {
        let (ty, offset) = btf.member(task, name)?;
        let valid = if index == TASK_GROUP_LEADER {
            btf.pointee(ty.id)?.id == task.id
        } else {
            integer(ty, size, u32::from(signed))
        };
        if !valid || offset % size != 0 {
            return Err(UnsupportedBtf(name));
        }
        offsets[index] = u64::from(offset);
    }

    // arm64 Linux 6.6 task_cpu(p) reads p->thread_info.cpu, including at sched_waking.
    let (thread, base) = btf.member(task, "thread_info")?;
    if thread.kind != 4 || !btf.named(thread.name, "thread_info") {
        return Err(UnsupportedBtf("thread_info type"));
    }
    let (cpu, offset) = btf.member(thread, "cpu")?;
    let combined = u64::from(base) + u64::from(offset);
    if !integer(cpu, 4, 0) || combined % 4 != 0 {
        return Err(UnsupportedBtf("thread_info.cpu type or alignment"));
    }
    offsets[TASK_CPU] = combined;
    Ok(offsets)
}

#[cfg(test)]
mod tests;
