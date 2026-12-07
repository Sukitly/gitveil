mod diff;
mod document;
mod merge;

pub use diff::{Change, ChangeKind, diff};
pub use document::{DocumentConflict, DocumentMerge, merge_documents};
pub use merge::{Conflict, MergeResult, merge};
