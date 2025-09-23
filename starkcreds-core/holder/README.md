# StarkCreds Holder (Rust)

The holder binary demonstrates how private credential data can drive a Cairo computation while preserving privacy.

## Responsibilities

- Load the credential emitted by the issuer from `../artifacts/credential.json`.
- Invoke `scarb prove` on the verifier’s Cairo program with the private claim as input.
- Copy the generated proof to `../artifacts/proof.json` so the Rust verifier can consume it.

## Running the Holder

```bash
cd starkcreds-core/holder
cargo run -- --credential ../artifacts/credential.json --proof ../artifacts/proof.json --verbose
```

Use `--help` to customise the Cairo project directory, package name, or the path to the `scarb` executable. The `--verbose` flag surfaces the full `scarb prove` stdout/stderr for audit trails; by default the command runs quietly and only prints a success message.

## Implementation Notes

- The holder defaults to `scarb` on `PATH` and the Cairo program at `../verifier/cairo_program`, but both can be overridden at runtime.
- Proof directories under `verifier/cairo_program/target/` are ephemeral; the holder automatically selects the most recent execution to copy the proof file.
- Directory creation is handled automatically so a fresh clone can generate proofs without manual setup.
