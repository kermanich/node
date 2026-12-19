use crate::core::Core;
use std::sync::Arc;
pub async fn rebooted_without_core() {}
pub async fn containment(_: &Arc<Core>) {}
pub async fn hostile(_: &Arc<Core>) {}
pub async fn thirty(_: &Arc<Core>) {}
pub async fn holders(_: &Arc<Core>) {}
pub async fn rolling(_: &Arc<Core>) {}
pub async fn full_disk(_: &Arc<Core>) {}
pub async fn before_reboot(_: &Arc<Core>) {}
pub async fn rebooted(_: &Arc<Core>) {}
