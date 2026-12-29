# Topology-resilient research prototypes

This directory contains experimental watermarking methods. Nothing here is
used by the desktop GUI, production embedding API, or production audit path.

## Candidate A: multi-scale intrinsic surface field

Module: `intrinsic_field.py`

The prototype:

1. Builds a weighted vertex graph from mesh edges.
2. Selects the full set of equally best seed candidates near the area-weighted
   surface centroid using rotation-invariant local descriptors; exact ties are
   retained as a set rather than broken by vertex index.
3. Computes graph-geodesic distances from all selected seeds and averages them.
4. Normalizes distance by the maximum seed distance.
5. Generates a key-derived linear combination of 16 broad radial basis
   functions at multiple positions along the normalized geodesic coordinate.
6. Removes the area-weighted mean, normalizes the field, and embeds it as a
   small normal displacement.
7. Detects an aligned candidate by projecting candidate vertices onto the
   original unmarked triangle surface and correlating signed normal offsets
   with the interpolated keyed field.

Example:

```python
from research.topology_resilient.intrinsic_field import (
    embed_intrinsic_field,
    detect_intrinsic_field,
)

marked_vertices, metadata = embed_intrinsic_field(
    vertices, faces, secret_key="research-key", safety_divisor=1000
)

result = detect_intrinsic_field(
    candidate_vertices, candidate_faces, metadata, secret_key="research-key",
    correlation_threshold=0.70, register=True,
)
print(result)
```

The metadata object is a research sidecar containing the original geometry,
field, and normals. It is not encrypted, is not a production keyfile, and must
not be used to protect valuable or sensitive assets.

## Known limitations — do not overstate results

- The default detector mode assumes the candidate is already aligned. An
  explicit `register=True` research mode now applies area-weighted surface
  normalization and multi-hypothesis surface ICP to estimate rigid pose and
  uniform scale. Registration residual and signal correlation are reported
  separately. Partial-overlap search is not implemented.
- The first version explicitly rejects disconnected meshes.
- The seed is now set-valued for tied intrinsic descriptors, and QR channel
  signs use a positive-diagonal convention. A synthetic symmetric-sphere
  vertex-permutation regression checks field invariance. This is not yet a
  proof of invariance for arbitrary meshes or near-symmetric noisy scans.
- The field is a radial function of one geodesic coordinate, not a fully
  general intrinsic surface signal.
- The earlier, non-orthogonalized radial-basis version produced a wrong-key
  raw correlation of **0.7364**, above 0.70. The current prototype
  area-orthogonalizes the sampled features before applying key-derived
  coefficients and adds a 24-key wrong-key panel regression test. The detector
  still requires both stored key identity and the raw correlation gate; the
  key-identity check is not counted as evidence of geometric discrimination.
  The panel is a small synthetic regression, not a population-level security
  evaluation or a cryptographic claim.
- The current exact-surface projection relies on the existing triangle-surface
  index and its mesh-size/performance characteristics.
- No claims are made about decimation, smoothing, voxel reconstruction,
  cropping, adversarial removal, or forensic reliability.

## Tests

Run:

```bash
python -m pytest -q tests/research/test_intrinsic_field.py
```

The tests cover deterministic field generation, exact aligned detection,
a 24-key wrong-key score panel, vertex-order invariance on a symmetric
synthetic sphere, rigid-pose and uniform-scale registration, unmarked controls,
linear subdivision transfer, and explicit rejection of disconnected meshes. They are prototype
regression tests, not a robustness benchmark.

## Next research tasks

1. Improve key discrimination without relying solely on stored key identity.
2. Replace the single geodesic seed with a stable, multi-anchor intrinsic
   representation and test vertex-order invariance.
3. Add rigid registration as a separately measured stage.
4. Evaluate repeated decimation, remeshing, smoothing, cropping, and scanner
   noise trials on held-out source objects.
5. Compare against the existing surface-correspondence baseline using the
   predeclared protocol in `protocol.yaml`.


## Real-mesh pilot (2026-12-29)

An exploratory local reproduction on uploaded Objects 03, 05, and 10 found
exact marked correlations above 0.998 and a maximum raw score of 0.5701 across
72 wrong-key controls. On Object 03, linear subdivision preserved the signal
(correlation 0.9993), while Taubin smoothing and vertex-cluster decimation
suppressed it below 0.09. The default embedding amplitude failed all three
scanner-like noise trials even at sigma = 0.001 mean-edge length. A small
amplitude sweep showed improved noise tolerance at larger displacements, with
a corresponding increase in geometric distortion. No default was changed. The
sample is too small to support general robustness claims.

See [the pilot report](candidate-a-real-mesh-pilot-2026-12-29.md) and
[raw CSV](candidate-a-real-mesh-pilot-2026-12-29.csv). The pilot was a
standalone local reproduction of the field and exact surface-projection
calculations, not the production audit path or a committed benchmark runner.


## Candidate B: keyed local-patch signatures

Module: `local_patch.py`

Candidate B is a separate research hypothesis from Candidate A. It:
1. Builds a weighted vertex graph and selects an initial invariant anchor set.
2. Uses intrinsic farthest-point sampling to create multiple anchor sets.
3. Computes geodesic distance fields from those anchors.
4. Builds overlapping local radial patch features at multiple normalized radii.
5. Orthogonalizes the area-weighted feature bank and applies key-derived
   coefficients to form the watermark field.
6. Embeds the field as a normal displacement and detects it through aligned
   candidate-to-reference triangle projection.

It currently requires one connected component and aligned geometry. Its
metadata sidecar is plaintext. It has not yet been evaluated on the uploaded
real meshes, decimation, smoothing, cropping, scanner noise, or adversarial
removal. It is not a production keyfile or forensic method.

Candidate B tests are in `tests/research/test_local_patch.py`; they cover
determinism, exact/negative controls, linear subdivision, disconnected-mesh
rejection, and vertex-order permutation on a symmetric synthetic sphere.


### Candidate B real-mesh pilot

A local exploratory reproduction on Objects 03, 05, and 10 produced exact
marked correlations above 0.998 and a maximum raw score of 0.3843 across 72
wrong-key controls. Linear subdivision preserved the signal, but smoothing,
vertex-cluster decimation, and sigma = 0.001 mean-edge Gaussian noise reduced
the Object 03 score far below 0.70. Candidate B therefore does not yet solve
the robustness problem and is not a replacement for Candidate A or a
production method.

See [Candidate B pilot report](candidate-b-real-mesh-pilot-2026-12-29.md) and
[raw CSV](candidate-b-real-mesh-pilot-2026-12-29.csv). As with Candidate A,
this was a standalone local reproduction, not a production audit.


## Candidate C: hybrid spectral + spatial watermark

Module: `hybrid_watermark.py`

Candidate C combines a low-frequency FEM spectral field with Candidate B's
multi-anchor local-patch field. The spatial field is projected out of the
selected spectral eigenspace using the lumped-mass inner product, then its
area-weighted RMS energy is balanced against the spectral channel. The
detector reports spectral, patch, and combined correlations separately.

Current limitations:
- Requires unchanged indexed topology and aligned geometry.
- Uses a plaintext research metadata sidecar.
- The 0.70 value is an exploratory comparator only; the hybrid score has not
  been calibrated against the production detector.
- No real-mesh, decimation, smoothing, cropping, scanner-noise, or adversarial
  validation has been completed.

Tests are in `tests/research/test_hybrid_watermark.py`.


### Candidate C pilot

On uploaded Object 03, the balanced hybrid produced exact spectral, patch, and
combined correlations of 1.000, 0.707, and 1.000. In scanner-like noise trials,
the spectral channel remained high, but the patch and combined scores fell
below the 0.70 exploratory comparator; the conservative detector therefore
returns INCONCLUSIVE. Taubin smoothing suppressed all measured channels below
the comparator. The hybrid score is not calibrated to the production detector.

See [Candidate C pilot report](candidate-c-hybrid-pilot-2026-12-29.md) and
[raw CSV](candidate-c-hybrid-pilot-2026-12-29.csv).


## Amplitude versus noise tolerance

A follow-up on Object 03 varied the safety divisor from 1000 to 250. At
divisor 250, Candidates A and C crossed the 0.70 comparator in all three
sigma = 0.001 mean-edge noise trials; Candidate B remained just below it
(median 0.689). All candidates still failed after five Taubin smoothing
iterations. Peak displacement rose to 0.004 mean-edge lengths, so this is a
robustness/distortion trade-off, not an approved default change.

See [the amplitude sweep report](candidate-amplitude-sweep-object03-2026-12-29.md).


A broader amplitude follow-up across Objects 03, 05 and 10 found that safety
divisor 250 improved sigma = 0.001 mean-edge noise detection on some, but not
all, object/method combinations. It still failed every Taubin-5 smoothing
case, with peak displacement around 0.004 mean-edge lengths. No default
change is justified. See
[the three-mesh amplitude report](candidate-amplitude-sweep-3-meshes-2026-12-29.md).

## Geometric fidelity assessment

The displacement-versus-amplitude evidence and the missing surface-fidelity measurements are documented in [the geometric-fidelity assessment](geometric-fidelity-assessment-2026-12-29.md). No amplitude is considered safe or approved; the next benchmark revision must add normal displacement, symmetric surface distance, area/volume change, normal deviation, and mesh-validity metrics before domain-specific acceptance limits are set.


The first geometric-fidelity measurement engine is implemented in
`benchmarks/geometry_fidelity.py` and integrated into
`benchmarks/run_research_candidates.py`. It reports same-topology normal
displacement, area-weighted symmetric surface RMS/p95 distances, relative area
and conditionally available volume change, closest-face normal deviation, and
mesh validity. The runner records source-to-marked embedding metrics separately
from marked-to-transformed metrics. These measurements do not set a safe
distortion budget; domain-specific limits and held-out validation remain open.
See [the updated assessment](geometric-fidelity-assessment-2026-12-29.md).


## Candidate D: heat-method intrinsic fields with distributed redundancy

Candidate D is the next architecture hypothesis, documented in
[candidate-d-architecture.md](candidate-d-architecture.md). It investigates
heat-method geodesic fields from area-weighted source regions, continuous
surface sampling, and (only after the representation passes) redundant
multi-channel embedding with error-correcting codes.

The first milestone is D0: test whether the unmarked intrinsic descriptors
transfer more consistently across subdivision, remeshing, decimation, and
sampling noise than the graph-geodesic descriptors used by A and B. No
watermark embedding or production integration is authorized until this
representation test passes. The heat method is a numerical geodesic tool, not
a guarantee of watermark robustness.


### Candidate D0 implementation: heat-method distance primitive

Module: `heat_method.py`

The first isolated building block is implemented. It assembles a cotangent
FEM stiffness matrix and lumped area mass matrix, diffuses an area-weighted
source distribution, normalizes the negative heat gradient, and recovers an
approximate distance through a Poisson solve. The heat time is scaled by the
squared mean edge length.

The primitive currently accepts a set of source vertices on a connected,
non-degenerate triangle mesh. It does not yet select remeshing-stable source
regions, sample continuous fields, perform cross-mesh registration, embed a
watermark, or detect one. Disconnected meshes are rejected explicitly.

Run its focused tests with:

```bash
python -m pytest -q tests/research/test_heat_method.py
```

The seven initial tests cover an analytic sphere-distance comparison,
subdivision transfer at retained vertices, vertex-reordering invariance,
disconnected and degenerate input rejection, scale covariance, and a zero-cotangent-edge connectivity case. These are
unit-level numerical checks only; they do not establish Candidate D
watermark robustness.


## Candidate D0: PCA-region heat descriptors

Candidate D now has an initial descriptor feasibility implementation:

- `heat_method.py` computes approximate geodesic distance using a cotangent
  FEM heat solve and a Poisson recovery solve. It accepts either discrete
  source vertices or a nonnegative distributed source density.
- `heat_descriptor.py` defines six area-weighted PCA-extremal source regions,
  computes an area-normalized heat-distance field, and compares fields by
  bidirectional area-weighted surface sampling and closest-triangle projection.
- The PCA anchor frame is extrinsic, not fully intrinsic. Near-degenerate
  principal spectra are rejected explicitly rather than resolved by unstable
  axis choices. The geodesic field itself is intrinsic.
- Comparison reports both directional coverage values and correlations.
  The conservative score is withheld unless both directions have at least
  80% of samples within the configured projection-distance gate.
- No rigid registration is performed; the reference and candidate are assumed
  aligned. This is a descriptor-transfer experiment, not watermark embedding
  or detection.

Run the unit tests:

```bash
python -m pytest -q tests/research/test_heat_method.py tests/research/test_heat_descriptor.py
```

Run the real-mesh D0 panel:

```bash
python benchmarks/run_candidate_d0_descriptor.py \
  --input-dir /path/to/real_mesh_inventory \
  --out candidate-d0-results \
  --objects 3 5 10
```

The runner records vertex permutation, linear subdivision, Gaussian noise,
Taubin smoothing, vertex-cluster decimation, and a one-sided crop. It emits
JSON and CSV. The vertex-cluster decimator is a controlled approximation, not
quadric-error decimation. Linear subdivision is not an independent remeshing
algorithm.

The initial local panel on uploaded Objects 03, 05, and 10 found descriptor
correlations of approximately 0.928–0.948 after linear subdivision,
0.999994 or higher under the tested Gaussian noise, 0.99987 or higher after
Taubin smoothing, and 0.966–0.989 after vertex-cluster decimation up to 70%.
These are descriptor-transfer correlations, not watermark detection rates.
At 70% decimation, bidirectional coverage declined to approximately 0.86–0.93.
A 50% one-sided crop reduced reference-to-candidate coverage to approximately
0.50; the conservative descriptor score was correctly withheld as
INCONCLUSIVE. The panel is exploratory and does not include independent
remeshing algorithms, rigid registration, adversarial editing, or a held-out
object population.


## Candidate D0.1 — intrinsic operator and registration pilot

Candidate D now has an optional intrinsic-Delaunay heat operator in intrinsic_delaunay.py, a separate operator/registration wrapper in candidate_d01.py, and an optional VTK quadric-error decimation adapter in remeshing.py. The VTK dependency is research-only and is listed in requirements-research.txt.

The 2026-12-29 D0.1 pilot compared cotangent and intrinsic-Delaunay operators on Objects 03, 05, and 10. Same-surface descriptor correlations were 0.999981–0.999994, so no practical operator advantage has been established. A known-pose panel produced approximately 1.0 descriptor correlation with full bidirectional coverage. Three unrelated-object controls had only 0–1% coverage after PCA alignment, so their conservative scores were correctly withheld. An independent VTK quadric-error decimator at 50% face reduction retained 0.9732–0.9898 descriptor correlation with full coverage.

These are descriptor-transfer measurements only. The D0 acceptance gate remains open: the object panel is small, QEM has one reduction/seed, the cross-object scores were inconclusive for lack of overlap, and no independent isotropic remeshing or scanner reconstruction has been evaluated. No watermark was embedded or decoded. See the [Candidate D0.1 pilot report](../../benchmarks/candidate-d0.1-pilot-2026-12-29.md).
