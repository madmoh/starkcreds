use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use serde::{Deserialize, Serialize};

/// Credential claim persisted on disk by the issuer.
#[derive(Serialize, Deserialize, Debug)]
struct Claim {
    value: String,
    merkle_path: Vec<String>,
}

/// StarkCreds credential consumed by the holder.
#[derive(Serialize, Deserialize, Debug)]
struct StarkCredsCredential {
    issuer_public_key: String,
    merkle_root: String,
    signature: String,
    claim: Claim,
}

/// Command-line options for orchestrating proof generation.
#[derive(Parser)]
#[command(
    version,
    about = "Execute the verifier Cairo program with private inputs and produce a STARK proof.",
    long_about = None
)]
struct Args {
    /// Path to the credential JSON produced by the issuer.
    #[arg(
        long,
        value_name = "FILE",
        default_value = "../artifacts/credential.json"
    )]
    credential: PathBuf,

    /// Destination for the generated proof JSON.
    #[arg(long, value_name = "FILE", default_value = "../artifacts/proof.json")]
    proof: PathBuf,

    /// Cairo project directory that contains the verifier package.
    #[arg(long, value_name = "DIR", default_value = "../verifier/cairo_program")]
    cairo_project: PathBuf,

    /// Name of the Cairo package within the project.
    #[arg(long, value_name = "NAME", default_value = "verifier_program")]
    package: String,

    /// Path to the `scarb` executable.
    #[arg(long, value_name = "PATH", default_value = "scarb")]
    scarb: String,

    /// Print `scarb` stdout instead of running in quiet mode.
    #[arg(long)]
    verbose: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));

    let credential_path = resolve_path(crate_root, &args.credential);
    let proof_path = resolve_path(crate_root, &args.proof);
    let cairo_project = resolve_path(crate_root, &args.cairo_project);

    let credential = load_credential(&credential_path)?;
    let claim_value = credential
        .claim
        .value
        .parse::<u64>()
        .context("credential claim value must be an unsigned integer")?;

    run_scarb_prove(
        &args.scarb,
        &cairo_project,
        &args.package,
        claim_value,
        args.verbose,
    )?;

    let proof_source = latest_proof_path(&cairo_project, &args.package)?;
    if let Some(parent) = proof_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    fs::copy(&proof_source, &proof_path).with_context(|| {
        format!(
            "failed to copy proof from {} to {}",
            proof_source.display(),
            proof_path.display()
        )
    })?;

    eprintln!("proof copied to {}", proof_path.display());
    Ok(())
}

fn resolve_path(base: &Path, path: &PathBuf) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn load_credential(path: &Path) -> Result<StarkCredsCredential> {
    let json = fs::read_to_string(path)
        .with_context(|| format!("failed to read credential at {}", path.display()))?;
    serde_json::from_str(&json)
        .with_context(|| format!("failed to parse credential at {}", path.display()))
}

fn run_scarb_prove(
    scarb: &str,
    cairo_project: &Path,
    package: &str,
    claim_value: u64,
    verbose: bool,
) -> Result<()> {
    let mut command = Command::new(scarb);
    command.current_dir(cairo_project);
    command
        .arg("prove")
        .arg("-p")
        .arg(package)
        .arg("--arguments")
        .arg(claim_value.to_string())
        .arg("--execute")
        .arg("--no-build");

    if !verbose {
        command.arg("--quiet");
    }

    let output = command
        .output()
        .with_context(|| format!("failed to run scarb from {}", cairo_project.display()))?;

    if verbose {
        if !output.stdout.is_empty() {
            println!("{}", String::from_utf8_lossy(&output.stdout));
        }
        if !output.stderr.is_empty() {
            eprintln!("{}", String::from_utf8_lossy(&output.stderr));
        }
    }

    if !output.status.success() {
        return Err(anyhow!("scarb prove exited with status {}", output.status));
    }

    Ok(())
}

fn latest_proof_path(cairo_project: &Path, package: &str) -> Result<PathBuf> {
    let executions_root = cairo_project.join("target").join("execute").join(package);
    let entries = fs::read_dir(&executions_root).with_context(|| {
        format!(
            "failed to enumerate execution traces under {}",
            executions_root.display()
        )
    })?;

    let mut newest: Option<(u32, PathBuf)> = None;

    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        const PREFIX: &str = "execution";
        if let Some(suffix) = name.strip_prefix(PREFIX) {
            if let Ok(index) = suffix.parse::<u32>() {
                match &newest {
                    Some((current, _)) if *current >= index => {}
                    _ => newest = Some((index, path.clone())),
                }
            }
        }
    }

    let (_, execution_dir) = newest.ok_or_else(|| {
        anyhow!(
            "no execution directories found under {}",
            executions_root.display()
        )
    })?;

    let proof = execution_dir.join("proof").join("proof.json");
    if !proof.exists() {
        return Err(anyhow!(
            "expected proof at {} but it was not produced",
            proof.display()
        ));
    }
    Ok(proof)
}
