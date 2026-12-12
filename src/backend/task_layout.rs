use std::{error::Error, fmt};

use btfparse::{Offset, Readable, TypeInformation, TypeVariant};
use voir_wire::{
    TASK_CPU, TASK_EXIT_STATE, TASK_GROUP_LEADER, TASK_OFFSET_COUNT, TASK_PID, TASK_START,
    TASK_TGID,
};

#[derive(Debug)]
struct UnsupportedBtf(&'static str);

impl fmt::Display for UnsupportedBtf {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "unsupported task/tracepoint BTF: {}", self.0)
    }
}

impl Error for UnsupportedBtf {}

#[derive(Debug)]
struct InvalidBtf(btfparse::Error);

impl fmt::Display for InvalidBtf {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "invalid BTF {:?}: {}",
            self.0.kind(),
            self.0.message()
        )
    }
}

impl Error for InvalidBtf {}

struct Bytes<'a>(&'a [u8]);

impl Readable for Bytes<'_> {
    fn read(&self, offset: u64, buffer: &mut [u8]) -> btfparse::Result<()> {
        let bytes = usize::try_from(offset)
            .ok()
            .and_then(|start| {
                start
                    .checked_add(buffer.len())
                    .and_then(|end| self.0.get(start..end))
            })
            .ok_or_else(|| {
                btfparse::Error::new(btfparse::ErrorKind::InvalidOffset, "BTF read outside input")
            })?;
        buffer.copy_from_slice(bytes);
        Ok(())
    }
}

fn resolve(info: &TypeInformation, mut id: u32) -> Result<(u32, &TypeVariant), UnsupportedBtf> {
    for _ in 0..32 {
        if id == 0 {
            return Ok((0, &TypeVariant::Void));
        }
        let ty = info
            .get()
            .get(&id)
            .ok_or(UnsupportedBtf("type reference"))?;
        id = match ty {
            TypeVariant::Typedef(ty) => *ty.tid(),
            TypeVariant::Const(ty) => *ty.tid(),
            TypeVariant::Volatile(ty) => *ty.tid(),
            TypeVariant::Restrict(ty) => *ty.tid(),
            TypeVariant::TypeTag(ty) => *ty.tid(),
            _ => return Ok((id, ty)),
        };
    }
    Err(UnsupportedBtf("cyclic or deep type reference"))
}

fn integer(info: &TypeInformation, id: u32, size: usize, signed: bool, boolean: bool) -> bool {
    matches!(resolve(info, id), Ok((_, TypeVariant::Int(ty)))
        if *ty.size() == size && *ty.bits() == size * 8 && *ty.offset() == 0
        && *ty.signed() == signed && *ty.boolean() == boolean && !*ty.char())
}

fn points_to(info: &TypeInformation, id: u32, target: u32) -> bool {
    matches!(resolve(info, id), Ok((_, TypeVariant::Ptr(ty)))
        if resolve(info, *ty.tid()).is_ok_and(|(id, _)| id == target))
}

#[derive(Clone, Copy)]
enum Parameter {
    Task,
    Boolean,
    State,
}

fn trace_prototype<'a>(
    info: &'a TypeInformation,
    name: &'static str,
) -> Result<&'a btfparse::FuncProto, UnsupportedBtf> {
    let id = info.id_of(name).ok_or(UnsupportedBtf(name))?;
    let (_, TypeVariant::Ptr(pointer)) = resolve(info, id)? else {
        return Err(UnsupportedBtf(name));
    };
    let (_, TypeVariant::FuncProto(proto)) = resolve(info, *pointer.tid())? else {
        return Err(UnsupportedBtf(name));
    };
    Ok(proto)
}

fn prototype(
    info: &TypeInformation,
    name: &'static str,
    task: u32,
    parameters: &[Parameter],
) -> Result<(), UnsupportedBtf> {
    let proto = trace_prototype(info, name)?;
    let params = proto.parameter_list();
    // btf_trace_* includes the callback's data argument, absent from raw args[].
    if *proto.return_tid() != 0
        || params.len() != parameters.len() + 1
        || !points_to(info, params[0].tid(), 0)
    {
        return Err(UnsupportedBtf(name));
    }
    for (param, expected) in params[1..].iter().zip(parameters) {
        let valid = match expected {
            Parameter::Task => points_to(info, param.tid(), task),
            Parameter::Boolean => integer(info, param.tid(), 1, false, true),
            Parameter::State => integer(info, param.tid(), 4, false, false),
        };
        if !valid {
            return Err(UnsupportedBtf(name));
        }
    }
    Ok(())
}

fn wake_cpu_offset(
    info: &TypeInformation,
    task: &btfparse::Struct,
) -> Result<u64, Box<dyn Error + Send + Sync>> {
    // arm64 Linux 6.6 task_cpu(p) reads p->thread_info.cpu, including at sched_waking.
    let mut members = task
        .member_list()
        .iter()
        .filter(|field| field.name().as_deref() == Some("thread_info"));
    let field = members.next().ok_or(UnsupportedBtf("thread_info"))?;
    let Offset::ByteOffset(base) = field.offset() else {
        return Err(UnsupportedBtf("thread_info offset").into());
    };
    let (_, TypeVariant::Struct(thread_info)) = resolve(info, field.tid())? else {
        return Err(UnsupportedBtf("thread_info type").into());
    };
    if members.next().is_some()
        || thread_info.name().as_deref() != Some("thread_info")
        || usize::try_from(base)?
            .checked_add(*thread_info.size())
            .is_none_or(|end| end > *task.size())
    {
        return Err(UnsupportedBtf("thread_info bounds/type").into());
    }
    let mut members = thread_info
        .member_list()
        .iter()
        .filter(|field| field.name().as_deref() == Some("cpu"));
    let cpu = members.next().ok_or(UnsupportedBtf("thread_info.cpu"))?;
    let Offset::ByteOffset(offset) = cpu.offset() else {
        return Err(UnsupportedBtf("thread_info.cpu offset").into());
    };
    let offset = u64::from(offset);
    let combined = u64::from(base)
        .checked_add(offset)
        .ok_or(UnsupportedBtf("CPU offset overflow"))?;
    if members.next().is_some()
        || !integer(info, cpu.tid(), 4, false, false)
        || combined % 4 != 0
        || offset
            .checked_add(4)
            .is_none_or(|end| end > u64::try_from(*thread_info.size()).unwrap_or(0))
    {
        return Err(UnsupportedBtf("thread_info.cpu bounds/type").into());
    }
    Ok(combined)
}

fn parse(bytes: &[u8]) -> Result<TypeInformation, Box<dyn Error + Send + Sync>> {
    if bytes.get(..4) != Some(&[0x9f, 0xeb, 1, 0]) || bytes.len() > 64 * 1024 * 1024 {
        return Err(UnsupportedBtf("little-endian BTF v1 header/size").into());
    }
    let words: Option<Vec<u32>> = (4..24)
        .step_by(4)
        .map(|offset| {
            bytes
                .get(offset..offset + 4)?
                .try_into()
                .ok()
                .map(u32::from_le_bytes)
        })
        .collect();
    let words = words.ok_or(UnsupportedBtf("truncated header"))?;
    let header = words[0];
    if header < 24
        || [(words[1], words[2]), (words[3], words[4])]
            .iter()
            .any(|(offset, len)| {
                header
                    .checked_add(*offset)
                    .and_then(|start| start.checked_add(*len))
                    .is_none_or(|end| u64::from(end) > u64::try_from(bytes.len()).unwrap_or(0))
            })
    {
        return Err(UnsupportedBtf("type/string section bounds").into());
    }
    Ok(TypeInformation::new(&Bytes(bytes)).map_err(InvalidBtf)?)
}

pub(super) fn validate(
    bytes: &[u8],
) -> Result<[u64; TASK_OFFSET_COUNT], Box<dyn Error + Send + Sync>> {
    let info = parse(bytes)?;
    let switch = trace_prototype(&info, "btf_trace_sched_switch")?;
    let params = switch.parameter_list();
    let prev = params
        .get(2)
        .ok_or(UnsupportedBtf("switch prev argument"))?;
    let (_, TypeVariant::Ptr(pointer)) = resolve(&info, prev.tid())? else {
        return Err(UnsupportedBtf("switch prev pointer").into());
    };
    // BTF can contain several task_struct types; follow the actual hook's reference.
    let (task_id, TypeVariant::Struct(task)) = resolve(&info, *pointer.tid())? else {
        return Err(UnsupportedBtf("task_struct").into());
    };
    if task.name().as_deref() != Some("task_struct") {
        return Err(UnsupportedBtf("switch task type name").into());
    }
    let mut offsets = [0; TASK_OFFSET_COUNT];
    for (name, index, size, signed) in [
        ("pid", TASK_PID, 4, true),
        ("tgid", TASK_TGID, 4, true),
        ("start_boottime", TASK_START, 8, false),
        ("group_leader", TASK_GROUP_LEADER, 8, false),
        ("exit_state", TASK_EXIT_STATE, 4, true),
    ] {
        let mut members = task
            .member_list()
            .iter()
            .filter(|field| field.name().as_deref() == Some(name));
        let field = members.next().ok_or(UnsupportedBtf(name))?;
        let Offset::ByteOffset(offset) = field.offset() else {
            return Err(UnsupportedBtf(name).into());
        };
        let valid_type = if index == TASK_GROUP_LEADER {
            points_to(&info, field.tid(), task_id)
        } else {
            integer(&info, field.tid(), size, signed, false)
        };
        if members.next().is_some()
            || !valid_type
            || u64::from(offset) % u64::try_from(size)? != 0
            || usize::try_from(offset)?
                .checked_add(size)
                .is_none_or(|end| end > *task.size())
        {
            return Err(UnsupportedBtf(name).into());
        }
        offsets[index] = u64::from(offset);
    }
    offsets[TASK_CPU] = wake_cpu_offset(&info, task)?;
    prototype(
        &info,
        "btf_trace_sched_switch",
        task_id,
        &[
            Parameter::Boolean,
            Parameter::Task,
            Parameter::Task,
            Parameter::State,
        ],
    )?;
    prototype(
        &info,
        "btf_trace_sched_process_fork",
        task_id,
        &[Parameter::Task, Parameter::Task],
    )?;
    for name in [
        "btf_trace_sched_process_exit",
        "btf_trace_sched_wakeup",
        "btf_trace_sched_wakeup_new",
        "btf_trace_sched_waking",
    ] {
        prototype(&info, name, task_id, &[Parameter::Task])?;
    }
    Ok(offsets)
}

#[cfg(test)]
mod tests;
