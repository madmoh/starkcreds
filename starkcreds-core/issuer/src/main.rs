use std::path::{Path, PathBuf};

use anyhow::{ensure, Context, Result};
use clap::Parser;
use k256::ecdsa::{signature::Signer, Signature, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, CryptoRng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use starknet_core::crypto::compute_hash_on_elements;
use starknet_types_core::felt::Felt;

/// Credential claim recorded by the issuer.
#[derive(Serialize, Deserialize)]
struct Claim {
    value: String,
    merkle_path: Vec<String>,
}

/// StarkCreds credential emitted by the issuer binary.
#[derive(Serialize, Deserialize)]
struct StarkCredsCredential {
    issuer_public_key: String,
    merkle_root: String,
    signature: String,
    claim: Claim,
}

/// Command-line options for the issuer binary.
#[derive(Parser)]
#[command(
    version,
    about = "Issue a StarkCreds credential for the proof-of-concept workflow.",
    long_about = None
)]
struct Args {
    /// Numeric claim value embedded in the credential.
    #[arg(long, value_name = "CLAIM", default_value_t = 25)]
    claim_value: u64,

    /// Output path for the generated credential JSON.
    #[arg(
        long,
        value_name = "FILE",
        default_value = "../artifacts/credential.json"
    )]
    output: PathBuf,

    /// Optional 32-byte seed (hex) for deterministic key generation.
    #[arg(long, value_name = "HEX-SEED")]
    seed: Option<String>,

    /// Also print the credential JSON to stdout.
    #[arg(long)]
    stdout: bool,

    /// Skip writing the credential to disk.
    #[arg(long)]
    no_file: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();

    let mut rng = build_rng(args.seed.as_deref())?;
    let credential = issue_credential(args.claim_value, &mut rng);
    let credential_json = serde_json::to_string_pretty(&credential)?;

    if args.stdout {
        println!("{}", credential_json);
    }

    if !args.no_file {
        let output_path = resolve_output_path(&args.output);
        if let Some(parent) = output_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        std::fs::write(&output_path, credential_json.as_bytes())
            .with_context(|| format!("failed to write {}", output_path.display()))?;
        eprintln!("credential written to {}", output_path.display());
    }

    Ok(())
}

fn build_rng(seed: Option<&str>) -> Result<ChaCha20Rng> {
    match seed {
        Some(raw) => {
            let trimmed = raw.trim_start_matches("0x");
            let bytes = hex::decode(trimmed).context("seed must be valid hex")?;
            ensure!(
                bytes.len() == 32,
                "seed must decode to exactly 32 bytes (64 hex characters)"
            );
            let array: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("failed to convert seed to fixed array"))?;
            Ok(ChaCha20Rng::from_seed(array))
        }
        None => Ok(ChaCha20Rng::from_rng(OsRng).context("failed to access OS entropy")?),
    }
}

fn resolve_output_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
    }
}

fn issue_credential<R>(claim_value: u64, rng: &mut R) -> StarkCredsCredential
where
    R: RngCore + CryptoRng,
{
    let issuer_private_key = SigningKey::random(rng);
    let issuer_public_key = VerifyingKey::from(&issuer_private_key);

    let claim_value_felt = Felt::from(claim_value);
    let zero_felt = Felt::from(0);
    let merkle_root_felt = compute_hash_on_elements(&[claim_value_felt, zero_felt]);
    let merkle_root = merkle_root_felt.to_bytes_be();

    let signature: Signature = issuer_private_key.sign(&merkle_root);

    StarkCredsCredential {
        issuer_public_key: format!("0x{}", hex::encode(issuer_public_key.to_sec1_bytes())),
        merkle_root: format!("0x{}", hex::encode(merkle_root)),
        signature: format!("0x{}", hex::encode(signature.to_der())),
        claim: Claim {
            value: claim_value.to_string(),
            merkle_path: Vec::new(),
        },
    }
}
