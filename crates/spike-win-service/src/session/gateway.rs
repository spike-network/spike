use super::*;

impl<P: Platform> Session<P> {
    pub fn set_gateway(&mut self, platform: &mut P, enabled: bool) -> Result<bool> {
        if !enabled {
            restore_forwarding(platform)?;
            self.gateway = false;
            return Ok(self.gateway);
        }
        ensure!(
            self.active.is_some(),
            ServiceError::new(
                ErrorKind::NotPrepared,
                "gateway requires an active TUN session"
            )
        );
        let interfaces = [self.physical.luid, platform.adapter_luid(&self.adapter)];
        let result = self
            .check_network(platform)
            .and_then(|()| enable_forwarding(platform, &interfaces));
        if let Err(error) = result {
            self.gateway = false;
            return Err(match restore_forwarding(platform) {
                Ok(()) => error,
                Err(recovery) => {
                    error.context(format!("Gateway recovery is incomplete: {recovery:#}"))
                }
            });
        }
        self.gateway = true;
        Ok(self.gateway)
    }
}

fn enable_forwarding<P: Platform>(platform: &mut P, interfaces: &[u64]) -> Result<()> {
    let mut journal = platform.load_journal()?.ok_or_else(recovery_pending)?;
    journal.validate()?;
    for &luid in interfaces {
        match platform.ipv4_forwarding(luid)? {
            Some(true) => continue,
            Some(false) => {}
            None => anyhow::bail!("gateway interface is no longer available"),
        }
        if !journal.forwarding.contains(&luid) {
            journal.forwarding.push(luid);
            platform.store_journal(&journal)?;
        }
        platform.set_ipv4_forwarding(luid, true)?;
    }
    for &luid in interfaces {
        ensure!(
            platform.ipv4_forwarding(luid)? == Some(true),
            "IPv4 gateway forwarding did not become active"
        );
    }
    Ok(())
}

pub(super) fn restore_forwarding<P: Platform>(platform: &mut P) -> Result<()> {
    let Some(mut journal) = platform.load_journal()? else {
        return Ok(());
    };
    journal.validate()?;
    if journal.forwarding.is_empty() {
        return Ok(());
    }
    let mut errors = Vec::new();
    for luid in journal.forwarding.clone().into_iter().rev() {
        let restored = (|| -> Result<()> {
            if platform.ipv4_forwarding(luid)? == Some(true) {
                platform.set_ipv4_forwarding(luid, false)?;
                ensure!(
                    platform.ipv4_forwarding(luid)? != Some(true),
                    "IPv4 forwarding did not become inactive"
                );
            }
            Ok(())
        })();
        match restored {
            Ok(()) => journal.forwarding.retain(|entry| *entry != luid),
            Err(error) => errors.push(format!("{error:#}")),
        }
    }
    platform.store_journal(&journal)?;
    ensure!(
        errors.is_empty(),
        "Gateway forwarding restore failed: {}",
        errors.join("; ")
    );
    Ok(())
}
