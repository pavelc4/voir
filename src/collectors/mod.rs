/// A collector implemented by Voir.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Collector {
    /// Switch, wake, fork, and exit observation for one process lifetime.
    Scheduler,
}
