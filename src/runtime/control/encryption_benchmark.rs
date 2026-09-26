use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadCore, AeadInOut, KeyInit, Nonce, Tag};
use anyhow::{Result, anyhow};
use serde::Serialize;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const MIB: usize = 1024 * 1024;
const CHUNK_BYTES: usize = 16 * 1024;
static GATE: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(1)));

#[derive(Debug, thiserror::Error)]
#[error("encryption benchmark is running")]
pub(super) struct BenchmarkBusy;

pub(super) async fn run(size_mib: u16) -> Result<serde_json::Value> {
    let permit = Arc::clone(&GATE)
        .try_acquire_owned()
        .map_err(|_| BenchmarkBusy)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        measure(size_mib)
    })
    .await?
}

#[derive(Serialize)]
struct CipherMeasurement {
    algorithm: &'static str,
    encrypt_mib_per_s: f64,
    decrypt_mib_per_s: f64,
    encrypt_ns: u64,
    decrypt_ns: u64,
    verified: bool,
}

pub(super) fn measure(size_mib: u16) -> Result<serde_json::Value> {
    let aes128 = aes_gcm::Aes128Gcm::new_from_slice(&[0x42; 16])
        .map_err(|_| anyhow!("initialize AES-128-GCM benchmark"))?;
    let aes256 = aes_gcm::Aes256Gcm::new_from_slice(&[0x42; 32])
        .map_err(|_| anyhow!("initialize AES-256-GCM benchmark"))?;
    let chacha = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&[0x42; 32])
        .map_err(|_| anyhow!("initialize ChaCha20-Poly1305 benchmark"))?;
    let measurements = [
        measure_cipher("aes-128-gcm", aes128, size_mib)?,
        measure_cipher("aes-256-gcm", aes256, size_mib)?,
        measure_cipher("chacha20-poly1305", chacha, size_mib)?,
    ];
    Ok(serde_json::json!({
        "ok": measurements.iter().all(|measurement| measurement.verified),
        "data_size_mib": size_mib,
        "algorithms": measurements,
    }))
}

fn measure_cipher<C>(algorithm: &'static str, cipher: C, size_mib: u16) -> Result<CipherMeasurement>
where
    C: AeadInOut + AeadCore<NonceSize = U12>,
{
    let mut payload = vec![0x5a; MIB];
    let mut encrypted_for = Duration::ZERO;
    let mut decrypted_for = Duration::ZERO;
    let mut nonce_counter = 0_u64;
    let mut verified = true;
    for _ in 0..size_mib {
        let mut tags = Vec::<Tag<C>>::with_capacity(MIB / CHUNK_BYTES);
        let started = Instant::now();
        for chunk in payload.chunks_mut(CHUNK_BYTES) {
            let nonce = nonce_for::<C>(nonce_counter);
            tags.push(
                cipher
                    .encrypt_inout_detached(&nonce, &[], chunk.into())
                    .map_err(|_| anyhow!("{algorithm} encryption failed"))?,
            );
            nonce_counter += 1;
        }
        encrypted_for += started.elapsed();

        let first_nonce = nonce_counter - tags.len() as u64;
        let started = Instant::now();
        for (index, (chunk, tag)) in payload.chunks_mut(CHUNK_BYTES).zip(tags.iter()).enumerate() {
            let nonce = nonce_for::<C>(first_nonce + index as u64);
            cipher
                .decrypt_inout_detached(&nonce, &[], chunk.into(), tag)
                .map_err(|_| anyhow!("{algorithm} decryption failed"))?;
        }
        decrypted_for += started.elapsed();
        verified &= payload.iter().all(|byte| *byte == 0x5a);
    }
    let bytes = u64::from(size_mib) * MIB as u64;
    if !verified {
        return Err(anyhow!("{algorithm} round-trip verification failed"));
    }
    Ok(CipherMeasurement {
        algorithm,
        encrypt_mib_per_s: throughput_mib_per_s(bytes, encrypted_for),
        decrypt_mib_per_s: throughput_mib_per_s(bytes, decrypted_for),
        encrypt_ns: encrypted_for.as_nanos().min(u128::from(u64::MAX)) as u64,
        decrypt_ns: decrypted_for.as_nanos().min(u128::from(u64::MAX)) as u64,
        verified,
    })
}

fn nonce_for<C: AeadCore<NonceSize = U12>>(counter: u64) -> Nonce<C> {
    let mut nonce = Nonce::<C>::default();
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn throughput_mib_per_s(bytes: u64, elapsed: Duration) -> f64 {
    bytes as f64 / MIB as f64 / elapsed.as_secs_f64().max(f64::EPSILON)
}

#[cfg(test)]
mod tests {
    #[test]
    fn benchmark_encrypts_decrypts_and_verifies_each_cipher() {
        let result = super::measure(1).unwrap();
        assert_eq!(result["data_size_mib"], 1);
        assert_eq!(result["ok"], true);
        let algorithms = result["algorithms"].as_array().unwrap();
        assert_eq!(algorithms.len(), 3);
        for algorithm in algorithms {
            assert_eq!(algorithm["verified"], true);
            assert!(algorithm["encrypt_mib_per_s"].as_f64().unwrap() > 0.0);
            assert!(algorithm["decrypt_mib_per_s"].as_f64().unwrap() > 0.0);
        }
    }
}
