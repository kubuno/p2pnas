//! Demo mode (`KUBUNO_DEMO_MODE=1`, set by the core on a public demo instance).
//!
//! In the demo this node never talks to another machine:
//!
//! * peers cannot be added and the manifest cannot be restored from given
//!   addresses; repair, rebalance and the on-demand manifest backup (which all
//!   contact peers) are refused ([`is_blocked`], enforced by [`demo_guard`]);
//! * the embedded P2P listener, mDNS and DHT discovery, and the periodic repair
//!   and manifest-backup enqueuers are not started (see `main.rs`).
//!
//! Files stay on this node's local shard store, so uploading and browsing work.

use axum::{
    body::Body,
    extract::{Request, State},
    http::{Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

use crate::state::AppState;

/// Message shown by every refusal.
pub const DEMO_DISABLED_MESSAGE: &str = "Disabled in the demo";

/// Parses the `KUBUNO_DEMO_MODE` value (1 / true / yes / on).
pub fn parse_flag(value: &str) -> bool {
    matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

/// `true` when the demo forbids `method path`. `path` is as the module routes
/// it; a leading `/api/v1/p2pnas` or `/p2pnas` is tolerated.
pub fn is_blocked(method: &Method, path: &str) -> bool {
    let p = path
        .strip_prefix("/api/v1/p2pnas")
        .or_else(|| path.strip_prefix("/p2pnas").filter(|r| r.starts_with('/')))
        .unwrap_or(path);
    let read = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    let under = |prefix: &str| {
        p == prefix || p.strip_prefix(prefix).is_some_and(|r| r.starts_with('/'))
    };
    if read {
        return false;
    }
    // Contacts peers: handshake, shard exchange, restore from given addresses.
    (under("/admin/peers") && *method != Method::DELETE)
        || under("/admin/manifest-backup")
        || under("/admin/repair")
        || under("/admin/rebalance")
        // Replaces the node identity and manifest with an uploaded archive.
        || under("/admin/restore")
}

/// Layer refusing the requests of [`is_blocked`] with a 403. A no-op unless the
/// demo mode is on.
pub async fn demo_guard(State(state): State<AppState>, req: Request<Body>, next: Next) -> Response {
    if state.settings.demo_mode && is_blocked(req.method(), req.uri().path()) {
        tracing::info!(method = %req.method(), path = %req.uri().path(), "Demo mode: request refused");
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "DEMO_DISABLED",
                "message": DEMO_DISABLED_MESSAGE,
                "demo": true,
            })),
        )
            .into_response();
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_operations_are_refused() {
        for (m, p) in [
            (Method::POST, "/admin/peers"),
            (Method::POST, "/admin/manifest-backup"),
            (Method::POST, "/admin/manifest-backup/restore"),
            (Method::POST, "/admin/repair"),
            (Method::POST, "/admin/rebalance"),
            (Method::POST, "/admin/restore"),
            (Method::POST, "/api/v1/p2pnas/admin/peers"),
        ] {
            assert!(is_blocked(&m, p), "{m} {p} should be refused");
        }
    }

    #[test]
    fn everyday_use_stays_open() {
        for (m, p) in [
            (Method::GET, "/admin/peers"),
            (Method::GET, "/admin/manifest-backup"),
            (Method::DELETE, "/admin/peers/abc"),
            (Method::POST, "/files"),
            (Method::GET, "/files"),
            (Method::POST, "/folders"),
            (Method::POST, "/admin/quotas"),
        ] {
            assert!(!is_blocked(&m, p), "{m} {p} should stay open");
        }
    }

    #[test]
    fn flag_parsing() {
        assert!(parse_flag("1") && parse_flag(" TRUE ") && parse_flag("on") && parse_flag("yes"));
        assert!(!parse_flag("0") && !parse_flag("") && !parse_flag("off"));
    }
}
