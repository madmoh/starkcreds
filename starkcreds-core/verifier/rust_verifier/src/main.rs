use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, Context, Result};
use clap::Parser;

/// CLI arguments for the Rust verifier wrapper.
#[derive(Parser)]
#[command(
    version,
    about = "Verify StarkCreds proofs by delegating to scarb.",
    long_about = None
)]
struct Args {
    /// Path to the proof JSON emitted by the holder.
    #[arg(
        long,
        value_name = "FILE",
        default_value = "../../artifacts/proof.json"
    )]
    proof: PathBuf,

    /// Cairo project directory that contains the verifier package.
    #[arg(long, value_name = "DIR", default_value = "../cairo_program")]
    cairo_project: PathBuf,

    /// Name of the Cairo package to verify against.
    #[arg(long, value_name = "NAME", default_value = "verifier_program")]
    package: String,

    /// Path to the `scarb` executable.
    #[arg(long, value_name = "PATH", default_value = "scarb")]
    scarb: String,

    /// Print the full `scarb` output even on success.
    #[arg(long)]
    verbose: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));

    let proof_path = resolve_path(crate_root, &args.proof);
    let cairo_project = resolve_path(crate_root, &args.cairo_project);

    run_scarb_verify(
        &args.scarb,
        &cairo_project,
        &args.package,
        &proof_path,
        args.verbose,
    )?
    .exit_ok()?;

    eprintln!("verification succeeded for {}", proof_path.display());
    Ok(())
}

fn resolve_path(base: &Path, path: &PathBuf) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn run_scarb_verify(
    scarb: &str,
    cairo_project: &Path,
    package: &str,
    proof_file: &Path,
    verbose: bool,
) -> Result<CommandOutput> {
    let mut command = Command::new(scarb);
    command.current_dir(cairo_project);
    command
        .arg("verify")
        .arg("-p")
        .arg(package)
        .arg("--proof-file")
        .arg(proof_file.as_os_str());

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

    Ok(CommandOutput { output })
}

struct CommandOutput {
    output: std::process::Output,
}

impl CommandOutput {
    fn exit_ok(self) -> Result<()> {
        if self.output.status.success() {
            Ok(())
        } else {
            Err(anyhow!(
                "scarb verify exited with status {}\n{}",
                self.output.status,
                String::from_utf8_lossy(&self.output.stderr)
            ))
        }
    }
}
