use anyhow::{Context, Result};
use std::future::Future;
use std::time::Duration;

#[cfg(windows)]
pub(super) fn awake_time() -> Duration {
    use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTimePrecise;
    let mut ticks = 0;
    // SAFETY: the output points to a live u64. The clock counts 100 ns ticks
    // since boot and excludes time in sleep or hibernation.
    unsafe { QueryUnbiasedInterruptTimePrecise(&mut ticks) };
    Duration::from_nanos(ticks.saturating_mul(100))
}

pub(super) async fn while_awake<T>(
    budget: Duration,
    now: impl Fn() -> Duration,
    operation: impl Future<Output = T>,
) -> Result<T> {
    let start = now();
    tokio::pin!(operation);
    let mut remaining = budget;
    loop {
        match tokio::time::timeout(remaining, &mut operation).await {
            Ok(result) => return Ok(result),
            Err(timeout) => {
                remaining = budget.saturating_sub(now().saturating_sub(start));
                if remaining.is_zero() {
                    return Err(timeout).context("detaching managed TUN timed out");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn detach_can_finish_after_sleep_without_resubmission() {
        let (reply, ack) = tokio::sync::oneshot::channel();
        let start = tokio::time::Instant::now();
        let awake = || start.elapsed().saturating_sub(Duration::from_secs(900));
        let detach = while_awake(Duration::from_secs(60), awake, ack);
        let wake = async {
            tokio::time::sleep(Duration::from_secs(905)).await;
            reply.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(detach, wake);
        result.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_detach_times_out_after_awake_budget() {
        let start = tokio::time::Instant::now();
        let budget = Duration::from_secs(60);
        let error = while_awake(budget, || start.elapsed(), std::future::pending::<()>())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "detaching managed TUN timed out");
        assert_eq!(start.elapsed(), budget);
    }
}
