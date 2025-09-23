# StarkCreds: Verifiable Computation with Privacy-Preserving Credentials

StarkCreds extends the familiar issuer–holder–verifier model of Verifiable Credentials with Cairo programs and STARK proofs. Instead of disclosing raw claims, a holder executes verifier-authored Cairo logic against private credential data and delivers a succinct proof of correct computation.

## Why StarkCreds?

- **Computational disclosure** – Prove the outcome of computations on sensitive claims without leaking underlying values.
- **STARK-native credential format** – Credentials commit to data through Pedersen-friendly hashes and Merkle roots for seamless use within Cairo.
- **Trustless verification** – Verifiers rely on STARK proofs instead of re-running holder logic or inspecting private inputs.

## Proof-of-Concept Components

The PoC keeps the workflow intentionally small so the mechanics remain clear:

- **Issuer (`starkcreds-core/issuer`)** – Rust binary that creates a single-claim credential, signs its Merkle root, and stores the result in `starkcreds-core/artifacts/credential.json`.
- **Holder (`starkcreds-core/holder`)** – Rust binary that loads the credential, invokes the Cairo program via `scarb prove`, and writes a proof to `starkcreds-core/artifacts/proof.json`.
- **Verifier (`starkcreds-core/verifier`)**
  - `cairo_program/` defines the verification logic (currently “double the claim and expose the result”).
  - `rust_verifier/` wraps `scarb verify` so the proof can be checked from a CLI.

Refer to the root `README.md` for the shortest end-to-end walkthrough.

### Command-Line Reference

- `cargo run -- --help` in `issuer/` exposes switches for deterministic seeds, alternative output paths, and emitting credentials directly to stdout.
- `cargo run -- --help` in `holder/` lets you customise the credential/proof locations, Cairo package name, and verbosity when invoking `scarb prove`.
- `cargo run -- --help` in `verifier/rust_verifier/` controls the verification package, proof path, and output mode for `scarb verify`.

## Workflow Summary

1. The issuer signs the claim’s Merkle root and exports a StarkCreds credential.
2. The holder receives a Cairo program from the verifier, executes it with private inputs, and proves the run using `scarb prove`.
3. The verifier checks the STARK proof and accepts the computation without ever viewing the claim.

## Roadmap Ideas

- Stronger credential structures (multiple claims, explicit Merkle paths, revocation data).
- On-chain verification through Starknet contracts.
- Cairo code generation utilities driven by high-level presentation policies.

For a deeper dive into design goals and future work, see `plan.md` and `strategy.md` in this directory.
