pub mod desktop;
pub mod hosts;
pub mod peer;
pub mod sftp;
pub mod ssh;
pub mod system;

use bastion_core::BastionError;
use std::sync::Arc;
use tauri::{AppHandle, Emitter};

#[derive(Debug, Clone, serde::Serialize)]
pub struct ConnectPhasePayload {
    pub connect_id: String,
    pub phase: String,
    pub detail: Option<String>,
}

pub(crate) fn err_to_ipc(err: BastionError) -> String {
    err.to_structured_json().to_string()
}

pub(crate) fn cancelled_ipc_error() -> String {
    serde_json::json!({
        "code": "CANCELLED",
        "message": "已取消连接",
    })
    .to_string()
}

pub(crate) fn make_connect_phase_hook(
    app: &AppHandle,
    connect_id: Option<&String>,
) -> Option<bastion_core::ssh::ConnectPhaseCallback> {
    connect_id.map(|cid| {
        let app_handle = app.clone();
        let cid = cid.clone();
        Arc::new(move |evt: bastion_core::ssh::ConnectPhaseEvent| {
            let _ = app_handle.emit(
                "bastion://connect-phase",
                &ConnectPhasePayload {
                    connect_id: cid.clone(),
                    phase: evt.phase,
                    detail: evt.detail,
                },
            );
        }) as bastion_core::ssh::ConnectPhaseCallback
    })
}

pub use desktop::*;
pub use hosts::*;
pub use peer::*;
pub use sftp::*;
pub use ssh::*;
pub use system::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ActiveConnectRegistry;

    #[test]
    fn cancelled_error_serializes_structured_code() {
        let parsed: serde_json::Value =
            serde_json::from_str(&cancelled_ipc_error()).expect("valid JSON");
        assert_eq!(parsed["code"], "CANCELLED");
        assert!(parsed["message"].as_str().is_some_and(|m| !m.is_empty()));
    }

    #[tokio::test]
    async fn active_connects_stale_finish_does_not_remove_newer_handle() {
        let reg = ActiveConnectRegistry::default();
        let t1 =
            tokio::spawn(async { tokio::time::sleep(std::time::Duration::from_secs(60)).await });
        let tok1 = reg.register("cid-1", t1.abort_handle()).await;

        let t2 =
            tokio::spawn(async { tokio::time::sleep(std::time::Duration::from_secs(60)).await });
        let tok2 = reg.register("cid-1", t2.abort_handle()).await;
        assert_ne!(tok1, tok2);

        // Previous task must be aborted when replaced
        let t1_res = t1.await;
        assert!(t1_res.is_err() && t1_res.unwrap_err().is_cancelled());

        // Stale task calling finish(tok1) must NOT remove newer task (tok2)
        assert!(!reg.finish("cid-1", tok1).await);

        // Cancelling cid-1 must still abort newer task t2
        assert!(reg.cancel("cid-1").await);
        let t2_res = t2.await;
        assert!(t2_res.is_err() && t2_res.unwrap_err().is_cancelled());

        // Subsequent finish(tok2) returns false cleanly
        assert!(!reg.finish("cid-1", tok2).await);
    }
}
