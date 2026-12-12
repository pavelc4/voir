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
mod tests {
    use super::*;

    #[test]
    fn the_verified_adapter_ignores_event_ids_and_accepts_field_spacing() {
        validate_switch_format(SUPPORTED_FORMAT).unwrap();
        validate_switch_format(
            &SUPPORTED_FORMAT
                .replace("ID: 97", "ID: 1234")
                .replace('\t', "  "),
        )
        .unwrap();
    }

    #[test]
    fn unknown_missing_duplicated_or_malformed_fields_are_rejected() {
        for (before, after, field) in [
            ("name: sched_switch", "name: sched_wakeup", "event name"),
            ("pid_t prev_pid", "pid_t other_pid", "prev_pid"),
            ("offset:24", "offset:20", "prev_pid"),
            ("long prev_state", "unsigned long prev_state", "prev_state"),
            ("offset:32", "offset:36", "prev_state"),
            ("size:8", "size:4", "prev_state"),
            ("offset:56", "offset:52", "next_pid"),
            ("signed:1", "signed:0", "prev_pid"),
            ("\"+\"", "\"?\"", "state encoding"),
        ] {
            let changed = SUPPORTED_FORMAT.replace(before, after);
            assert_ne!(changed, SUPPORTED_FORMAT);
            assert_eq!(
                validate_switch_format(&changed),
                Err(UnsupportedSwitchLayout(field))
            );
        }
        let duplicated =
            format!("{SUPPORTED_FORMAT}\nfield:pid_t prev_pid; offset:24; size:4; signed:1;\n");
        assert_eq!(
            validate_switch_format(&duplicated),
            Err(UnsupportedSwitchLayout("prev_pid"))
        );
        assert!(validate_switch_format("").is_err());
        let without_state = SUPPORTED_FORMAT.split("print fmt:").next().unwrap();
        assert_eq!(
            validate_switch_format(without_state),
            Err(UnsupportedSwitchLayout("state encoding"))
        );
    }
}
