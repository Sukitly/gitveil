mod diff;
mod merge;

pub use diff::{Change, ChangeKind, diff};
pub(crate) use merge::merge_partial;
pub use merge::{Conflict, MergeResult, merge};
