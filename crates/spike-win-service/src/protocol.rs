//! Control pipe contract between the application and the service.
//!
//! Each message is a big-endian `u32` length followed by one JSON value. A
//! session belongs to the connection that prepared it: closing that
//! connection, including by process exit, restores the system network.

use crate::plan::TunPlan;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

pub const PIPE_NAME: &str = r"\\.\pipe\spike-tun-service";
pub const SERVICE_NAME: &str = "SpikeTun";
pub const PROTOCOL_VERSION: u32 = 2;
pub const MAX_MESSAGE: usize = 256 * 1024;

pub fn require_gateway_protocol(protocol: u32) -> Result<()> {
    ensure!(
        protocol >= 2,
        "Gateway Mode requires an updated TUN service"
    );
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Version,
    /// Creates the adapter and returns the application end of its packet
    /// pipe, already duplicated into the caller. No route or DNS changes.
    Prepare {
        plan: Box<TunPlan>,
    },
    /// Installs routes and the resolver policy after the Core attached.
    Activate,
    /// Confirms the physical network and every owned change are unchanged.
    Validate,
    SetGateway {
        enabled: bool,
    },
    Stop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Version {
        version: String,
        protocol: u32,
    },
    Prepared {
        interface: String,
        /// Handle value valid in the calling process; the caller owns it.
        pipe: u64,
    },
    Activated {
        dns: DnsMode,
    },
    Valid,
    Gateway {
        enabled: bool,
    },
    Stopped,
    Error {
        kind: ErrorKind,
        message: String,
    },
}

/// How system DNS reaches the TUN resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    /// A catch-all name resolution policy rule sends every query to the TUN.
    Policy,
    /// Group Policy owns name resolution rules; only the adapter's DNS server
    /// and metric steer queries, so other adapters may still answer.
    AdapterOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    InvalidRequest,
    Unauthorized,
    Busy,
    NotPrepared,
    AlreadyActive,
    NetworkChanged,
    OwnershipChanged,
    RecoveryFailed,
    Failed,
}

#[derive(Debug)]
pub struct ServiceError {
    pub kind: ErrorKind,
    pub message: String,
}

impl ServiceError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ServiceError {}

impl From<anyhow::Error> for ServiceError {
    fn from(error: anyhow::Error) -> Self {
        match error.downcast::<Self>() {
            Ok(error) => error,
            Err(error) => Self::new(ErrorKind::Failed, format!("{error:#}")),
        }
    }
}

impl From<ServiceError> for Response {
    fn from(error: ServiceError) -> Self {
        Self::Error {
            kind: error.kind,
            message: error.message,
        }
    }
}

pub fn write_message<T: Serialize>(stream: &mut impl Write, message: &T) -> Result<()> {
    let body = serde_json::to_vec(message)?;
    ensure!(body.len() <= MAX_MESSAGE, "control message is too large");
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    stream.write_all(&frame)?;
    stream.flush()?;
    Ok(())
}

/// Reads one message, or `None` when the peer closed between messages.
pub fn read_message<T: for<'de> Deserialize<'de>>(stream: &mut impl Read) -> Result<Option<T>> {
    let mut header = [0; 4];
    match stream.read_exact(&mut header) {
        Ok(()) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    }
    let length = u32::from_be_bytes(header) as usize;
    ensure!(
        (1..=MAX_MESSAGE).contains(&length),
        "invalid control message length"
    );
    let mut body = vec![0; length];
    stream.read_exact(&mut body)?;
    Ok(Some(serde_json::from_slice(&body)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip_and_reject_bad_lengths() {
        assert!(require_gateway_protocol(1).is_err());
        assert!(require_gateway_protocol(2).is_ok());
        let plan = TunPlan::parse(crate::plan::tests::plan_value()).unwrap();
        let mut buffer = Vec::new();
        for request in [
            Request::Version,
            Request::Prepare {
                plan: Box::new(plan),
            },
            Request::Stop,
            Request::SetGateway { enabled: true },
            Request::SetGateway { enabled: false },
        ] {
            buffer.clear();
            write_message(&mut buffer, &request).unwrap();
            let decoded: Request = read_message(&mut buffer.as_slice()).unwrap().unwrap();
            assert_eq!(decoded, request);
        }
        assert!(
            read_message::<Request>(&mut [].as_slice())
                .unwrap()
                .is_none()
        );
        assert!(read_message::<Request>(&mut [0, 0, 0, 0].as_slice()).is_err());
        assert!(read_message::<Request>(&mut [0xff, 0, 0, 0].as_slice()).is_err());
        let response = serde_json::to_value(Response::Activated {
            dns: DnsMode::AdapterOnly,
        })
        .unwrap();
        assert_eq!(
            response,
            serde_json::json!({"result": "activated", "dns": "adapter_only"})
        );
    }
}
