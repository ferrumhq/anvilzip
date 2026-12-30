mod audio_preview;
pub mod broker;
pub mod cancel;
pub mod drag_out;
mod image_preview;
pub mod integration;
pub mod ipc;
pub mod platform;
pub mod qos;
pub mod reflink;
pub mod secure_temp;
mod shell_replace;
pub mod size_scan;
pub mod volumes;
mod window_frame;
pub mod worker;
mod worker_age;

pub use broker::{ArchiveListing, AudioPreview, Broker, ImagePreviewPixels, SandboxConfig};
pub use cancel::CancelHandle;
pub use drag_out::{
    DragOutEffects, DragOutOutcome, DragRequest, DragZone, DragZoneAction, run_with_drag_progress,
    start_os_file_drag,
};
pub use integration::{
    CONTEXT_MENU_ITEMS, ContextMenuItemSpec, FORMAT_ASSOC_GROUPS, FormatAssocGroup,
    IntegrationApplyReport, IntegrationConfig, UnownedExtension, apply_integration,
    format_supported, integration_supported, menus_come_with_package, query_integration_state,
    remove_all_integration, unowned_extensions, write_package_files,
};
pub use ipc::{
    ExtractSummary, ExtractionPolicyDto, SandboxSelfTestReport, SandboxStatus, WorkerErrorKind,
    WorkerRequest, WorkerResponse,
};
pub use secure_temp::{SecureTempDir, SecureTempFile, ViewerWatchOptions, spawn_stale_temp_sweep};
pub use volumes::{SystemVolume, VolumeKind, list_system_volumes, volume_used_bytes};
pub use window_frame::apply_own_caption_theme;
pub use worker::run_worker_stdio;

/// CLI flag passed by [`Broker`] when spawning the current executable as an isolated worker.
pub const WORKER_FLAG: &str = "--internal-sandbox-worker";
