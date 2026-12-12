use std::num::NonZeroU64;

use crate::{
    error::{BackendError, BackendFailure, Operation},
    observation::Record,
};

pub(super) struct Reader {
    epoch: NonZeroU64,
    pub(super) errors: u64,
}

impl Reader {
    pub(super) fn new(epoch: NonZeroU64) -> Self {
        Self { epoch, errors: 0 }
    }

    pub(super) fn epoch(&self) -> NonZeroU64 {
        self.epoch
    }

    pub(super) fn decode(&mut self, bytes: &[u8]) -> Result<Record, BackendError> {
        let result = super::decoder::decode(bytes)
            .map_err(|error| BackendError::new(Operation::Decode, error))
            .and_then(|record| {
                if record.meta.session_epoch == self.epoch {
                    Ok(record)
                } else {
                    Err(BackendError::new(
                        Operation::Decode,
                        BackendFailure::Epoch {
                            expected: self.epoch.get(),
                            actual: record.meta.session_epoch.get(),
                        },
                    ))
                }
            });
        if result.is_err() {
            self.errors = self.errors.saturating_add(1);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    pub(super) fn exit(epoch: u64) -> Vec<u8> {
        let mut bytes = vec![0; usize::from(voir_wire::EXIT_SIZE)];
        bytes[0..2].copy_from_slice(&voir_wire::VERSION.to_le_bytes());
        bytes[2..4].copy_from_slice(&voir_wire::EXIT_SIZE.to_le_bytes());
        bytes[4..6].copy_from_slice(&voir_wire::KIND_EXIT.to_le_bytes());
        bytes[16..24].copy_from_slice(&1_u64.to_le_bytes());
        bytes[24..32].copy_from_slice(&epoch.to_le_bytes());
        bytes[40..44].copy_from_slice(&42_u32.to_le_bytes());
        bytes
    }

    #[test]
    fn rejected_bytes_and_old_epochs_keep_typed_sources_and_do_not_poison_the_reader() {
        let mut reader = Reader::new(NonZeroU64::new(7).unwrap());
        assert_eq!(reader.epoch().get(), 7);
        let error = reader.decode(&[]).unwrap_err();
        assert_eq!(error.operation, Operation::Decode);
        assert!(
            error
                .source()
                .unwrap()
                .is::<super::super::decoder::DecodeError>()
        );
        let error = reader.decode(&exit(6)).unwrap_err();
        assert_eq!(
            error.source().unwrap().downcast_ref::<BackendFailure>(),
            Some(&BackendFailure::Epoch {
                expected: 7,
                actual: 6
            })
        );
        assert_eq!(reader.decode(&exit(7)).unwrap().meta.session_epoch.get(), 7);
        assert_eq!(reader.errors, 2);
        reader.errors = u64::MAX;
        assert!(reader.decode(&[]).is_err());
        assert_eq!(reader.errors, u64::MAX);
    }
}

#[cfg(all(test, voir_dhat, not(target_os = "android")))]
mod memory;
