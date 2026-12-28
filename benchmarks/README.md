# Synthetic benchmark protocol

Run from the repository root:

    pip install -r requirements-dev.txt
    python benchmarks/run_benchmark.py --out benchmark-results

The benchmark covers three controlled mesh families:

- Ellipsoid with distinct principal axes.
- Irregular, radially perturbed closed surface.
- Elliptic torus.

For each family it tests exact watermark recovery, rigid rotation + translation
+ uniform scale, Gaussian noise at 0.1x, 0.25x, 0.5x and 1x the maximum watermark
displacement, and a 2x-noise stress condition. Negative controls include the
unwatermarked source, independently keyed payloads embedded in the same source
geometry, and a different object family. A lower-resolution sampling probe is
reported separately as a stress case.

The default command runs 100 wrong-key controls per family and 10,000 random
coefficient-vector null trials per family. Reports include overall and
per-family ROC AUC, false-accept and false-reject rates, Wilson 95% intervals,
and an exploratory Youden threshold. The threshold is not automatically
changed by the benchmark.

Outputs are written to `benchmark-results.json` and `benchmark-cases.csv`.
GitHub Actions runs the fixed-seed benchmark on branch pushes after the
Python-version test matrix and uploads the files as the
`synthetic-forensic-benchmark` artifact. Pull-request runs execute the unit
tests; the benchmark runs once on the corresponding branch push.

## Interpretation and limitations

This is an engineering benchmark on synthetic geometry. It can expose code
defects and characterize behavior under controlled transformations. It cannot
establish archaeological reliability, performance on real scans, robustness to
adversarial watermark removal, legal provenance, or courtroom admissibility.
The random-vector null simulation is not a substitute for independent negative
mesh specimens, and synthetic shapes are not independent archaeological objects.

Before making forensic claims, collect a representative and independently
curated dataset of archaeological and non-archaeological meshes; separate
specimens by object (not by transformed copy) into development and held-out
sets; pre-register attack conditions and acceptance criteria; and report
ROC/DET curves, false-accept and false-reject rates with confidence intervals
for each material, scanner, mesh density, and processing condition. Threshold
selection must use development data only, then be frozen before held-out
evaluation.