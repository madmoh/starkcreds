# StarkCreds Verifier – Cairo Program

This package contains the Cairo program executed by the holder during proof generation. It encodes the verifier’s policy for the StarkCreds proof-of-concept.

## Current Logic

- Accepts a single private input `claim_value`.
- Performs a toy computation (`claim_value * 2`) to demonstrate verifiable computation.
- Returns the computed value so it can be exposed through the STARK proof.

Real deployments would replace the hardcoded constants (`DUMMY_MERKLE_ROOT`, `DUMMY_ISSUER_PK_HASH`) and add Merkle proof validation plus signature checks.

## Usage

The holder invokes this program through `scarb prove`, building the execution trace and proof automatically. Developers can experiment locally by running:

```bash
cd starkcreds-core/verifier/cairo_program
scarb prove -p verifier_program --arguments 25 --execute
```

The resulting trace and proof are left in `target/execute/verifier_program/` and should be treated as build artefacts.
