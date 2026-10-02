//! Named Tailscale form fields. Runtime validation remains in the core runtime.

use serde::Serialize;

#[derive(Clone, Copy, Serialize)]
pub struct TailscaleEditorKeySpec {
    pub key: &'static str,
    pub kind: &'static str,
    pub sensitive: bool,
}

pub const TAILSCALE_EDITOR_KEYS: &[TailscaleEditorKeySpec] = &[
    TailscaleEditorKeySpec {
        key: "auth-key",
        kind: "string",
        sensitive: true,
    },
    TailscaleEditorKeySpec {
        key: "interactive-login",
        kind: "bool",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "control-url",
        kind: "string",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "hostname",
        kind: "string",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "derp-only",
        kind: "bool",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "auto-add-magic-dns-rule",
        kind: "bool",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "exit-node",
        kind: "string",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "idle-keepalive",
        kind: "integer",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "prefer-ipv6",
        kind: "bool",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "dns-server",
        kind: "string",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "mtu",
        kind: "integer",
        sensitive: false,
    },
];
