# StarkCreds Issuer (Rust)

The issuer binary creates a minimal StarkCreds credential suitable for the proof-of-concept workflow.

## Responsibilities

- Generate an ECDSA key pair and sign the Merkle root of a single numeric claim.
- Produce a `StarkCredsCredential` JSON document containing the public key, Merkle root, signature, and claim payload.
- Ensure the credential is written to `../artifacts/credential.json`, creating the directory when required.

## Running the Issuer

```bash
cd starkcreds-core/issuer
cargo run -- --claim-value 42 --seed 0x5f... --output ../artifacts/credential.json
```

Flags provide deterministic runs (`--seed` expects 32 bytes of hex), alternative claim values, optional stdout emission (`--stdout`), and the ability to skip writing to disk (`--no-file`). Any relative path is resolved from the crate directory.

## Implementation Notes

- Pedersen-friendly hashing is provided through `starknet_core::crypto::compute_hash_on_elements` to stay aligned with Cairo expectations.
- `StarkCredsCredential` mirrors the structure used by the holder to keep JSON parsing trivial.
- The claim value is configurable at runtime; the helper returns a `StarkCredsCredential` so downstream tooling can reuse it directly in tests.
