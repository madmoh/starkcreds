# StarkCreds Contract (Cairo)

This package contains an experimental Starknet contract that manages issuer state for the StarkCreds research prototype. It focuses on revocation registry updates and flow status tracking so the on-chain component can stay synchronised with off-chain credential lifecycles.

## Highlights

- Stores issuer metadata (schema pointers, verifying keys, revocation registry hashes) with ownership controls enforced through Starknet account addresses.
- Emits events for issuer creation, registry updates, and flow status changes to support off-chain monitoring and analytics.
- Provides read accessors so verifiers or ancillary services can fetch the latest revocation material.

## Building and Testing

```bash
cd starkcreds-contract
scarb build
scarb test
```

`snfoundry.toml` includes a sample devnet profile if you wish to interact with a local Starknet environment using `sncast`.

## Next Steps

- Integrate full revocation registry proofs rather than relying on trusted hashes.
- Align key material with the StarkCreds issuer binary so signatures can be checked end-to-end.
- Expose permissioned flows for automated updates from off-chain agents.
