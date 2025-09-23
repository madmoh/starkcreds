# StarkCreds Proof of Concept Strategy

This document outlines the simplified strategy for the initial Proof of Concept (PoC) of StarkCreds, focusing on the most basic interactions between the Issuer, Holder, and Verifier.

## Core Principles for PoC

1.  **Simplest Possible Workflow:** Minimize complexity to establish the fundamental flow.
2.  **Single Claim Credential:** The credential will contain only one claim (e.g., a number).
3.  **No Validators (Initial):** No complex validation rules for the claim during issuance or verification.
4.  **Simplest Presentation Statements:** The holder will prove only the existence and value of the single claim.
5.  **Basic Computational Disclosure:** The verifiable computation will be a straightforward arithmetic operation (e.g., multiplying the claim value by 2).
6.  **Rust for Off-Chain Components:** Issuer and Holder logic will be implemented in Rust.
7.  **Cairo for On-Chain/Provable Logic:** The Verifier's request will be a Cairo program, and the Holder will execute it to generate a STARK proof.

## Workflow Details

### 1. Issuer (Rust)

**Role:** Creates and signs the STARK-friendly credential.

**Operations:**
*   Generates an ECDSA key pair (for signing the Merkle root).
*   Receives a single claim value (e.g., "25").
*   Hashes the claim value using a STARK-friendly hash function (Pedersen).
*   Constructs a Merkle tree with this single claim hash as its only leaf.
*   Signs the Merkle root with its ECDSA private key.
*   Packages the `issuer_public_key`, `merkle_root`, `signature`, the original `claim_value`, and its `merkle_path` (which will be empty for a single-leaf tree) into a JSON object.
*   Sends this JSON object to the Holder.

### 2. Holder (Rust & Cairo)

**Role:** Stores the credential, receives a Cairo program from the Verifier, executes it with private data, and generates a STARK proof.

**Operations:**
*   Receives and stores the `StarkCredsCredential` JSON object from the Issuer.
*   Receives a Cairo program from the Verifier (as a `.cairo` file).
*   **Compiles the Cairo program.**
*   **Executes the compiled Cairo program**, providing:
    *   **Private Input:** The `claim_value` from their credential.
    *   **Public Inputs:** The `merkle_root` from their credential, the `issuer_public_key`, and any other public parameters required by the Cairo program (e.g., the expected result of the computation).
*   The Cairo program will:
    *   Re-hash the private `claim_value`.
    *   Verify the `claim_value` against the `merkle_root` using the `merkle_path` (this will be a simple check for a single-leaf tree).
    *   Perform the specified computation (e.g., `result = claim_value * 2`).
    *   Assert that the computed result matches a public expected result (or return the result as a public output).
*   **Generates a STARK proof** of the correct execution of the Cairo program.
*   Sends the STARK proof and the public inputs to the Verifier.

### 3. Verifier (Rust & Cairo)

**Role:** Defines the verification logic as a Cairo program, and verifies the STARK proof received from the Holder.

**Operations:**
*   **Generates a Cairo program** (`.cairo` file) that encapsulates the verification logic and the desired computation. This program will:
    *   Define expected public inputs (e.g., `merkle_root`, `issuer_public_key`, `expected_computation_result`).
    *   Define expected private inputs (e.g., `claim_value`, `merkle_path`).
    *   Contain Cairo code to:
        *   Verify the Merkle proof for the `claim_value` against the `merkle_root`.
        *   Perform the verifiable computation (e.g., `computed_result = claim_value * 2`).
        *   Assert that `computed_result` matches the `expected_computation_result` (or return `computed_result`).
*   Sends this Cairo program to the Holder.
*   Receives the STARK proof and public inputs from the Holder.
*   **Verifies the STARK proof** using a Cairo verifier (e.g., `starknet-rs` or a dedicated verifier library).
*   If the proof is valid, the Verifier trusts that the computation was performed correctly on a valid, privately held claim.