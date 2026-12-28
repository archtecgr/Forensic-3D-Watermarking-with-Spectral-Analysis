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

## Topology-change robustness pilot

Install the development dependencies (including trimesh and scikit-image), then
run the real-mesh pilot from the repository root:

    python benchmarks/run_topology_robustness.py --input-dir /path/to/obj-set --out topology-results --password "temporary-benchmark-password"

By default the runner applies vertex-cluster decimation at 25%, 50%, and 70%
target reductions; linear subdivision; voxel surface reconstruction; Taubin
smoothing; a half-space crop; scanner-like Gaussian noise; and v3 full-audit
vertex-order ICP checks on fragmented Objects 07, 08, and 11. Use
`--objects 3` and `--fragmented-icp-objects ""` to restrict the run to the
primary topology test mesh, or specify comma-separated object IDs. It refuses
any threshold other than exactly 0.70. Consistent-mass embedding remains
opt-in and the runner creates v3 keyfiles for its experiments.

The completed pilot report and case-level CSV are
[topology-robustness-pilot-2026-12-28.md](topology-robustness-pilot-2026-12-28.md)
and [topology-robustness-pilot-2026-12-28.csv](topology-robustness-pilot-2026-12-28.csv).
The pilot found failures under decimation and smoothing, and inconclusive
registration under subdivision, voxel remeshing, and cropping. Scanner-noise
tolerance was narrow in the tested Object 03 setup. Large fragmented-mesh v3
vertex-order ICP checks passed, but those preserve topology and do not establish
remeshing robustness. The 70% decimation case and broader held-out repeats
remain outstanding.

These are engineering observations on user-supplied meshes, not independent
archaeological specimen validation. Keep threshold 0.70 frozen and the
consistent-mass path opt-in until a pre-registered held-out evaluation supports
a change.
