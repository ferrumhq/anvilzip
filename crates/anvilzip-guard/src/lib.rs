#![forbid(unsafe_code)]

mod dir_budget;
pub mod fs_guard;
pub mod motw;
pub mod parallel;
pub mod policy;
pub mod quota;

pub use fs_guard::{ensure_parent_dirs, resolve_within_root};
pub use motw::{MotwTag, is_dangerous_extension, propagate_motw, read_motw, write_motw};
pub use parallel::{ParallelGuard, ParallelGuardedFile};
pub use policy::{
    ConflictPolicy, DiskReservePolicy, ExtractionPolicy, GuardContext, GuardedFile,
    ProgressSnapshot, compute_adaptive_reserve,
};
pub use quota::{QuotaConfig, QuotaReader, QuotaWriter, extract_anvilzip_error};
