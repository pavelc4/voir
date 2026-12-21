use std::fmt;

use voir_wire::{SWITCH_NEXT_TID_OFFSET, SWITCH_PREV_STATE_OFFSET, SWITCH_PREV_TID_OFFSET};

const SUPPORTED_FORMAT: &str = include_str!("fixtures/sched_switch.format");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct UnsupportedSwitchLayout(pub(crate) &'static str);

impl fmt::Display for UnsupportedSwitchLayout {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "unsupported sched_switch layout: {}", self.0)
    }
}

impl std::error::Error for UnsupportedSwitchLayout {}

fn state_format(text: &str) -> Option<&str> {
    text.lines().find(|line| line.starts_with("print fmt:"))
}

pub(crate) fn validate_switch_format(format: &str) -> Result<(), UnsupportedSwitchLayout> {
    if !format
        .lines()
        .any(|line| line.trim() == "name: sched_switch")
    {
        return Err(UnsupportedSwitchLayout("event name"));
    }
    for (field, declaration, offset, size) in [
        ("prev_pid", "pid_t prev_pid", SWITCH_PREV_TID_OFFSET, 4),
        ("prev_state", "long prev_state", SWITCH_PREV_STATE_OFFSET, 8),
        ("next_pid", "pid_t next_pid", SWITCH_NEXT_TID_OFFSET, 4),
    ] {
        let mut lines = format.lines().filter(|line| {
            line.trim().starts_with("field:")
                && line
                    .split(';')
                    .next()
                    .is_some_and(|decl| decl.split_whitespace().last() == Some(field))
        });
        let line = lines.next().ok_or(UnsupportedSwitchLayout(field))?;
        let expected = [
            format!("field:{declaration}"),
            format!("offset:{offset}"),
            format!("size:{size}"),
            "signed:1".to_owned(),
        ];
        if lines.next().is_some()
            || !line
                .split(';')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .eq(expected)
        {
            return Err(UnsupportedSwitchLayout(field));
        }
    }
    // Field widths alone cannot establish the kernel's reported-state/preemption encoding.
    if state_format(format) != state_format(SUPPORTED_FORMAT) {
        return Err(UnsupportedSwitchLayout("state encoding"));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
