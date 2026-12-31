//! A verified candidate stays in private tmpfs until a separate install request.
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::configuration::{IoMessage, Session};
use crate::digest::sha256;
use crate::lease::read_regular;
use crate::operation::{Paths, ResultState};
use crate::private_file::{directory, remove, sibling_write};
use crate::updates::Product;

const INVALID: &str = "The prepared update is missing or invalid";

#[derive(Serialize, Deserialize)]
struct Receipt {
    version: String,
    channel: String,
    sha256: String,
}

impl Product {
    fn staging(self, paths: &Paths) -> PathBuf {
        paths.run.join(format!("{}-prepared", self.name()))
    }

    fn receipt(self, paths: &Paths, channel: &str) -> Option<Receipt> {
        let stage = self.staging(paths);
        let data = read_regular(&stage.join("verified.json")).ok()?;
        let receipt: Receipt = serde_json::from_reader(data).ok()?;
        (receipt.channel == channel
            && self.allowed(channel, &receipt.version).is_ok()
            && read_regular(&stage.join("payload")).is_ok())
        .then_some(receipt)
    }

    pub(crate) fn prepared(self, paths: &Paths, channel: &str) -> String {
        self.receipt(paths, channel)
            .map(|r| r.version)
            .unwrap_or_default()
    }

    pub(crate) fn clear(self, paths: &Paths) -> io::Result<()> {
        remove(&self.staging(paths))
    }

    pub(crate) fn save(
        self,
        session: &mut Session<'_>,
        version: &str,
        payload: &Path,
    ) -> Result<(), String> {
        let paths = session.paths();
        let stage = self.staging(paths);
        let channel = self.channel();
        self.allowed(&channel, version)?;
        let publish = || -> io::Result<()> {
            let sha256 = sha256(read_regular(payload)?)?;
            let receipt = Receipt {
                version: version.into(),
                channel,
                sha256,
            };
            self.clear(paths)?;
            directory(&stage)?;
            std::fs::rename(payload, stage.join("payload"))?;
            sibling_write(&stage.join("verified.json"), &serde_json::to_vec(&receipt)?)
        };
        publish().message(INVALID)?;
        session.terminal(
            "prepared",
            ResultState::Succeeded,
            "Update downloaded and checked",
        );
        Ok(())
    }

    pub(crate) fn verified(self, paths: &Paths, version: &str) -> Result<PathBuf, String> {
        let payload = self.staging(paths).join("payload");
        let receipt = self
            .receipt(paths, &self.channel())
            .filter(|r| r.version == version)
            .ok_or(INVALID)?;
        if read_regular(&payload).and_then(sha256).message(INVALID)? != receipt.sha256 {
            let _ = self.clear(paths);
            return Err(INVALID.into());
        }
        Ok(payload)
    }
}
