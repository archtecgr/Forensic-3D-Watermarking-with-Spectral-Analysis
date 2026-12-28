# Synthetic benchmark protocol

Run from the repository root:

    pip install -r requirements-dev.txt
    python benchmarks/run_benchmark.py --out benchmark-results

The script performs the following controlled experiments:

- Positive controls: an unchanged watermarked sphere, rigid rotation +
  translation + uniform scale, and several levels of additive Gaussian noise.
- Negative controls: the unwatermarked source, independently keyed payloads
  embedded in the same source geometry, and a different synthetic object.
- Sampling stress probe: a lower-resolution sphere representing a changed
  vertex sampling. It is not counted as a positive control.
- Null-score simulation: independent random coefficient vectors compared with
  the owner's payload, with a Wilson 95% interval for the observed tail rate.

It writes `benchmark-results.json` and `benchmark-cases.csv`. GitHub Actions
runs a fixed-seed version after the unit-test matrix and uploads both files as
the `synthetic-forensic-benchmark` artifact.

## Interpretation

This is an engineering smoke benchmark on synthetic geometry. It can expose
software defects and characterize behavior under controlled transformations.
It cannot establish archaeological reliability, performance on real scans,
robustness to adversarial watermark removal, legal provenance, or courtroom
admissibility. In particular, random-vector null simulations are not a
replacement for independent negative mesh specimens.

Before making forensic claims, collect a representative and independently
curated dataset of archaeological and non-archaeological meshes; separate
specimens by object (not by transformed copy) into development and held-out
sets; pre-register attack conditions and acceptance criteria; and report
ROC/DET curves, false-accept and false-reject rates with confidence intervals
for each material, scanner, mesh density, and processing condition. Threshold
selection must use development data only, then be frozen before held-out
evaluation.