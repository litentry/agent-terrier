//! Portable wire contracts without service, catalog or network dependencies.

use serde::{Deserialize, Serialize};

pub mod knowledge_history;
pub mod presets;
mod systemone;

pub use systemone::*;

/// #693 — the launch / pull lifecycle a delegate publishes on its own feeds
/// (`ChannelEventKind::Lifecycle`, JSON body): `booting` → `restoring` (checkpoint) → `syncing` (k of n namespaces)
/// → `ready`; `degraded` when the engine is down or a pull failed (chat still
/// answers — the mirror is never load-bearing); `pulling` while a periodic
/// pass runs. Counts and milliseconds only — never a line of knowledge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[ts(export, export_to = "../../../apps/parent-control/lib/generated/")]
#[serde(rename_all = "lowercase")]
pub enum LifecycleStage {
    Booting,
    Restoring,
    Syncing,
    Ready,
    Degraded,
    Pulling,
}

impl LifecycleStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            LifecycleStage::Booting => "booting",
            LifecycleStage::Restoring => "restoring",
            LifecycleStage::Syncing => "syncing",
            LifecycleStage::Ready => "ready",
            LifecycleStage::Degraded => "degraded",
            LifecycleStage::Pulling => "pulling",
        }
    }

    /// A turn may run: the knowledge is there (or a periodic pass is merely
    /// refreshing it).
    pub fn answers(&self) -> bool {
        matches!(self, LifecycleStage::Ready | LifecycleStage::Pulling)
    }
}

/// #693 — one lifecycle report (the body of a `lifecycle` event).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[ts(export, export_to = "../../../apps/parent-control/lib/generated/")]
pub struct DelegateLifecycle {
    pub stage: LifecycleStage,
    /// One human line: `"2 of 3 namespaces"`, `"engine unreachable"`.
    pub detail: String,
    /// Namespaces pulled so far / in total (a syncing pass).
    pub done: u32,
    pub total: u32,
    /// Lines mirrored / deleted by the last pass.
    #[ts(type = "number")]
    pub mirrored: u64,
    #[ts(type = "number")]
    pub deleted: u64,
    /// Milliseconds the last pass (or stage) took.
    #[ts(type = "number")]
    pub ms: u64,
    /// Stage-tagged errors of the last pass (`"fetch travel: …"`).
    pub errors: Vec<String>,
    #[ts(type = "number")]
    pub ts_millis: u64,
    /// The receipt of the pass's durable audit row (op_kind 105): the
    /// `envelope_hash` the audit worker answered, so a reader fetches the REAL
    /// row by hash. Only on the report that ends a pull pass whose row landed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub audit_envelope_hash: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_wire_values_and_readiness_are_stable() {
        for (stage, label, ready) in [
            (LifecycleStage::Booting, "booting", false),
            (LifecycleStage::Restoring, "restoring", false),
            (LifecycleStage::Syncing, "syncing", false),
            (LifecycleStage::Ready, "ready", true),
            (LifecycleStage::Degraded, "degraded", false),
            (LifecycleStage::Pulling, "pulling", true),
        ] {
            assert_eq!(stage.as_str(), label);
            assert_eq!(stage.answers(), ready);
            assert_eq!(serde_json::to_value(stage).unwrap(), label);
        }
        assert!(serde_json::from_str::<LifecycleStage>(r#""unknown""#).is_err());
    }

    #[test]
    fn reports_round_trip_without_inventing_an_audit_receipt() {
        let mut value = serde_json::json!({
            "stage": "syncing", "detail": "", "done": 2, "total": 3,
            "mirrored": 5, "deleted": 1, "ms": 10, "errors": [], "ts_millis": 50
        });
        let report: DelegateLifecycle = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(report).unwrap(), value);
        value["audit_envelope_hash"] = "test-receipt".into();
        let report: DelegateLifecycle = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(report).unwrap(), value);
    }
}
