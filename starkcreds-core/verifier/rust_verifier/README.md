# StarkCreds Verifier (Rust)

This CLI wraps `scarb verify` so the StarkCreds proof-of-concept can validate proofs from the command line.

## Responsibilities

- Locate the holder’s proof at `../../artifacts/proof.json`.
- Call `scarb verify` on the Cairo package to validate the proof.
- Surface success or stderr output to make debugging straightforward.

## Running the Verifier

```bash
cd starkcreds-core/verifier/rust_verifier
cargo run -- --proof ../../artifacts/proof.json --verbose
```

Flags allow you to point at alternate Cairo projects, package names, or proof files. `--verbose` prints the underlying `scarb verify` stdout/stderr; without it the wrapper only reports success or failure via exit code and a succinct message.
