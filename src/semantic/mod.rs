mod diff;
mod document;
mod merge;

pub use diff::{Change, ChangeKind, diff};
pub(crate) use document::{DocumentConflict, merge_documents};
pub use merge::{Conflict, MergeResult, merge};
