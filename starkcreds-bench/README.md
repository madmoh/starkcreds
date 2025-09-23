# Selective-Credential Benchmarks

`starkcreds-bench` hosts a collection of benchmarking scenarios that exercise the [`anoncreds-v2`](https://github.com/hyperledger/anoncreds-rs) primitives across different credential shapes. It is intentionally verbose: each scenario streams CSV-friendly logs that capture every phase of issuance, presentation, and verification so that external tooling can profile execution time.

## Why keep it?

- **Comparative baselines** – StarkCreds experiments can be contrasted with traditional AnonCreds workflows by replaying the same schema or disclosure settings here.
- **Stress testing** – The harness pushes the library through large claim counts, wide claims, blinded issuance, and diverse statement types.
- **Data collection** – The emitted CSV rows are ready for ingestion into notebooks or statistical packages for reproducibility studies.

## Usage

Compile and run with the desired scenario:

```bash
cd starkcreds-bench
cargo run --release -- <mode> <iterations>
```

The primary modes are:

- `0` – exhaustive sweep over schema/program configurations (used for CSV generation).
- `1` – claim-count stress test (`iterations` controls the number of runs per count).
- `2` – claim-size stress test (`iterations` controls the number of runs per size).

Each run prints lines in the form `validator,claim,blind,statement,disclose,phase,duration`, where `duration` is a `std::time::Instant` delta.

> Tip: pipe the output through `tee` or redirect to `results.csv` for later analysis. The helper script `filter_runtime.sh` converts mixed time units into seconds for easier plotting.

## Next Steps

The harness still uses ad-hoc argument parsing and lacks unit tests. Converting it to a structured CLI (e.g., `clap` with named subcommands) and exporting metrics in a richer format (JSON or Parquet) would make it friendlier for future reproducibility artefacts.
