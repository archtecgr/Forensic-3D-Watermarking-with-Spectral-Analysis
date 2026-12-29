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


## Comparing vertex and triangle-surface correspondence

The topology runner can evaluate both audit methods on the same transformed
candidate, using the same v3 keyfile and frozen 0.70 threshold:

    python benchmarks/run_topology_robustness.py --input-dir /path/to/obj-set --out topology-results --password "temporary-benchmark-password" --methods vertex,surface

Use `--methods surface` to run only the experimental triangle-surface path.
The surface path uses area-weighted normalization so linear subdivision does
not change the normalization frame, triangle-surface ICP for different
tessellations, barycentric point-to-triangle projection, bidirectional
reference/candidate coverage checks, and confidence-weighted extraction.

For performance, ordinary meshes use the radius-bounded exact triangle query.
Large or highly fragmented meshes use a 16-nearest-triangle-centroid local
candidate search; the returned audit result marks
`correspondence_approximate=True` in this case. This local candidate search is
not a global exact-nearest guarantee. Results must be interpreted alongside
the coverage gates and the explicit approximate-search flag.

The pilot report
[surface-correspondence-milestone-2026-12-28.md](surface-correspondence-milestone-2026-12-28.md)
records the current Object 03 results and the larger fragmented-mesh v3
permutation checks. The new path passes the subdivision probe and improves
single-seed scanner-like noise tolerance in this mesh, but does not recover the
signal after the tested decimation or smoothing. Cropping remains inconclusive.


## Unified research-candidate benchmark (A/B/C)

Run the research-only candidates against the same uploaded OBJ meshes:

```bash
python benchmarks/run_research_candidates.py \
  --input-dir /path/to/real_mesh_inventory \
  --out /path/to/candidate-benchmark-results \
  --objects 1,2,3,4,5,6,7,8,9,10,11 \
  --noise-repeats 20 \
  --methods A \
  --safety-divisor 1000
```

The `--safety-divisor` option is forwarded to all three candidate embedders and recorded in every CSV row and the JSON summary. Its default remains 1000; lower values create stronger embedding perturbations. For controlled amplitude comparisons, run separate processes and output directories at each predeclared divisor (for example, 1000 and 250).

Run each object in its own process and repeat with `--methods B` and `--methods C`,
each using a different output directory. Separate processes avoid accumulating
native sparse-matrix and geometry-library allocations across candidates and
large object sequences. Combine the per-object CSV files after completion.

Expected input names are `object_01.obj` through `object_11.obj`. The runner
writes `candidate-benchmark.csv` and `candidate-benchmark.json`, with
per-object progress persisted after each mesh. The CSV records exact marked,
unmarked, wrong-key, pose, linear subdivision, vertex-cluster decimation,
Taubin smoothing, and repeated Gaussian-noise cases, plus embedding/detection
runtime, candidate sizes, geometric displacement, and process peak RSS.

Candidate A has one opt-in rigid/uniform-scale registration case on Object 03;
other objects are marked INCONCLUSIVE to bound ICP cost. Candidate C's sparse spectral embedding is also capped at 25,000
vertices. Candidate B and C do not yet implement registration, so those rows
are explicitly INCONCLUSIVE. Candidate C currently requires unchanged indexed topology and
therefore reports INCONCLUSIVE for topology-changing transformations. A/B
require connected meshes; fragmented inputs are recorded as setup errors
rather than silently repaired.

The 0.70 value is retained as a fixed exploratory comparator. It is not
calibrated for Candidate B or C and must not be interpreted as a validated
decision threshold. Process peak RSS is a high-water mark for the whole Python
process, not a per-case allocation measurement. Vertex-cluster decimation is
an explicitly approximate decimator, not quadric-error decimation. This
runner does not make provenance, authenticity, ownership, or forensic/legal
reliability claims.


### Latest real-mesh pilot report

The 2026-12-29 unified A/B/C pilot and its limitations are documented in
[candidate-benchmark-real-mesh-2026-12-29.md](candidate-benchmark-real-mesh-2026-12-29.md).
The benchmark found reliable exact-marked and subdivision controls on the
connected meshes, but decimation, smoothing and scanner-like noise remain
major weaknesses. No production settings were changed.


## Geometric-fidelity metrics for research candidates

The unified candidate runner now records both embedding distortion (original
source to marked mesh) and transformation distortion (marked mesh to each
transformed candidate). Alongside the existing corresponding-vertex RMS and
peak displacement, it reports:

- RMS and maximum absolute signed normal displacement when indexed topology is
  unchanged;
- separate reference-to-candidate and candidate-to-reference sampled-surface
  RMS, 95th-percentile, and maximum distances, plus symmetric summaries;
- relative surface-area change;
- relative volume change only when both meshes are watertight and
  winding-consistent;
- median and 95th-percentile closest-face normal deviation;
- mesh validity summaries (watertightness, winding consistency, degenerate
  faces, unreferenced vertices, and connected-component count).

The directional distances are important for partial-overlap cases: a cropped
candidate can remain close to the reference everywhere it exists while
omitting part of the reference surface. Candidate-to-reference distance alone
would miss that loss; reference-to-candidate distance exposes it. Distances
are computed by exact closest-triangle queries from deterministic,
area-weighted surface samples. They remain Monte-Carlo estimates, not exact
continuous Hausdorff distances.

Surface integrals use 4,000 deterministic samples per direction by default.
Normal-displacement correspondence metrics are omitted for changed indexed
topology; surface metrics remain available. Rigid-pose rows suppress
unregistered coordinate-frame distortion values while retaining the
source-to-watermark embedding metrics.

Run the metric regression tests with:

```bash
python -m pytest -q tests/research/test_geometry_fidelity.py tests/research/test_candidate_benchmark.py
```

These metrics do not define acceptance tolerances. Domain-specific geometric
limits must be predeclared against scan repeatability and intended conservation
or metrology use before any watermark amplitude is promoted.


## Reproducible amplitude and geometric-fidelity sweep

To run the full six-process comparison (Candidates A/B/C at safety divisors
1000 and 250) on Objects 03, 05, and 10 with 20 repeats per noise level:

```bash
python benchmarks/run_amplitude_fidelity_sweep.py \
  --input-dir /path/to/real_mesh_inventory \
  --out amplitude-fidelity-results
```

The orchestration script runs each candidate/divisor pair in a fresh process
with the same seed and transformation suite. It writes one combined
`amplitude-fidelity-sweep.csv` and `amplitude-fidelity-sweep.json`, plus
individual candidate-run folders and stdout/stderr logs. The JSON summary
compares exact-marked controls, embedding distortion, noise verdicts and
surface-distance estimates by noise level, Taubin-5 outcomes, and decimation
outcomes. Defaults are Objects 03, 05, and 10; divisors 1000 and 250; and
20 repeats per noise level. The runner does not promote an amplitude or
change production settings.

The sweep requires the input files `object_03.obj`, `object_05.obj`, and
`object_10.obj` (or the corresponding files for any explicitly selected
object IDs). Use the same curated mesh set for every run. Results remain
exploratory: the 0.70 comparator is not calibrated for Candidates B/C, and
geometric-fidelity estimates are not conservation or metrology acceptance
limits.

## Expanded amplitude and geometric-fidelity sweep

The six-run real-mesh comparison across Candidates A/B/C, safety divisors 1000
and 250, and Objects 03/05/10 completed with 1,260 rows (20 noise repeats per
mesh and sigma). The full findings and limitations are documented in
[amplitude-fidelity-sweep-results-2026-12-29.md](amplitude-fidelity-sweep-results-2026-12-29.md).
The run found that stronger amplitude improved correlation but did not produce
a 0.70-threshold match in the expanded scanner-like noise panel; smoothing and
decimation remain unresolved. Keep the default divisor at 1000.


## Candidate D0 descriptor-transfer benchmark

The unmarked Candidate D0 descriptor feasibility runner is
`run_candidate_d0_descriptor.py`. It evaluates vertex permutation, linear
subdivision, Gaussian noise, Taubin smoothing, vertex-cluster decimation, and
a one-sided crop. It reports descriptor correlation and bidirectional
surface coverage separately; the conservative correlation is withheld when
either direction has insufficient overlap.

Example:

```bash
python benchmarks/run_candidate_d0_descriptor.py \
  --input-dir /path/to/real_mesh_inventory \
  --out candidate-d0-results \
  --objects 3 5 10
```

The runner writes JSON and CSV. The initial 36-row pilot on Objects 03, 05,
and 10 is summarized in
[candidate-d0-descriptor-pilot-2026-12-29.md](candidate-d0-descriptor-pilot-2026-12-29.md).
This is a descriptor-transfer study, not a watermark embedding/detection
benchmark. Linear subdivision is not independent remeshing, and the
vertex-cluster decimator is not quadric-error decimation.


## Candidate D0.1 — intrinsic operator, registration, and QEM pilot

The Candidate D0.1 experiment is documented in candidate-d0.1-pilot-2026-12-29.md. Run the operator/pose/unrelated-object panel with run_candidate_d01.py. The independent VTK quadric-error decimation pilot is run per object with run_candidate_d01_qem.py; it requires the optional requirements-research.txt dependency. These experiments compare unmarked scalar descriptors only and do not embed or detect a watermark.
