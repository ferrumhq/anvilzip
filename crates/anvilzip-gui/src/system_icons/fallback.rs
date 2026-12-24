use super::{IconKey, RgbaIcon};

pub(super) struct PlatformBackend;

impl PlatformBackend {
    pub(super) const fn new() -> Self {
        Self
    }

    pub(super) fn extract(
        &mut self,
        _key: &IconKey,
        _target_px: u32,
        _dark_mode: bool,
    ) -> Option<RgbaIcon> {
        None
    }
}
