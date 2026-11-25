use anyhow::{Result, anyhow};
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce,
    Tag, UnboundKey,
};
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
    // ring is what the protocol data paths use for these three ciphers.
    let measurements = [
        measure_cipher("aes-128-gcm", &AES_128_GCM, size_mib)?,
        measure_cipher("aes-256-gcm", &AES_256_GCM, size_mib)?,
        measure_cipher("chacha20-poly1305", &CHACHA20_POLY1305, size_mib)?,
    ];
    Ok(serde_json::json!({
        "ok": measurements.iter().all(|measurement| measurement.verified),
        "data_size_mib": size_mib,
        "algorithms": measurements,
    }))
}

fn measure_cipher(
    algorithm: &'static str,
    aead: &'static Algorithm,
    size_mib: u16,
) -> Result<CipherMeasurement> {
    let key = UnboundKey::new(aead, &[0x42; 32][..aead.key_len()])
        .map_err(|_| anyhow!("initialize {algorithm} benchmark"))?;
    let cipher = LessSafeKey::new(key);
    let mut payload = vec![0x5a; MIB];
    let mut encrypted_for = Duration::ZERO;
    let mut decrypted_for = Duration::ZERO;
    let mut nonce_counter = 0_u64;
    let mut verified = true;
    for _ in 0..size_mib {
        let mut tags = Vec::<Tag>::with_capacity(MIB / CHUNK_BYTES);
        let started = Instant::now();
        for chunk in payload.chunks_mut(CHUNK_BYTES) {
            tags.push(
                cipher
                    .seal_in_place_separate_tag(nonce_for(nonce_counter), Aad::empty(), chunk)
                    .map_err(|_| anyhow!("{algorithm} encryption failed"))?,
            );
            nonce_counter += 1;
        }
        encrypted_for += started.elapsed();

        let first_nonce = nonce_counter - tags.len() as u64;
        let started = Instant::now();
        for (index, (chunk, tag)) in payload.chunks_mut(CHUNK_BYTES).zip(tags).enumerate() {
            let nonce = nonce_for(first_nonce + index as u64);
            cipher
                .open_in_place_separate_tag(nonce, Aad::empty(), tag, chunk, 0..)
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

fn nonce_for(counter: u64) -> Nonce {
    let mut nonce = [0; NONCE_LEN];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    Nonce::assume_unique_for_key(nonce)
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
