# starkcreds

StarkCreds is an academic exploration of privacy-preserving credentials that pair classical AnonCreds ideas with Starknet-friendly proving systems. The repository collects three complementary efforts:

- `starkcreds-core/` – a proof-of-concept showing how an issuer, holder, and verifier can collaborate through Rust binaries and a Cairo program to generate and validate STARK proofs over private claims.
- `starkcreds-contract/` – an experimental Starknet contract that manages issuer flows (registry updates, revocation, and eventing).
- `starkcreds-bench/` – an AnonCreds V2 benchmarking harness that inspired the selective-disclosure aspects of the work.

## Quick Start (Proof of Concept)

Prerequisites: the Rust toolchain (`cargo`) and the Starknet toolchain (`scarb`) must be installed and accessible in your `PATH`.

1. **Issue a credential**
   ```bash
   cd starkcreds-core/issuer
   cargo run -- --claim-value 25
   ```
   Output defaults to `starkcreds-core/artifacts/credential.json`. Use `cargo run -- --help` for deterministic seeding and custom destinations.

2. **Generate a proof as the holder**
   ```bash
   cd ../holder
   cargo run -- --verbose
   ```
   The holder executes `scarb prove` inside `starkcreds-core/verifier/cairo_program` and copies the proof to `starkcreds-core/artifacts/proof.json` (paths are configurable with flags).

3. **Verify the proof**
   ```bash
   cd ../verifier/rust_verifier
   cargo run -- --verbose
   ```
   The verifier CLI wraps `scarb verify` and surfaces the underlying tool output when `--verbose` is set.

Artifacts are ignored by default; each command regenerates the required files as needed.

## Repository Documents

- `starkcreds-core/plan.md` – conceptual design of the StarkCreds computation flow.
- `starkcreds-core/strategy.md` – the pared-down strategy used for this prototype.
- Component-specific READMEs live alongside their code for deeper dives.

## Housekeeping

The workspace excludes compiler outputs (`target/`), transient proof traces, and other build artefacts to keep the repository lean. Each Rust binary recreates what it needs at runtime, so cleaning the repo is as simple as deleting the generated contents of `starkcreds-core/artifacts/`.
