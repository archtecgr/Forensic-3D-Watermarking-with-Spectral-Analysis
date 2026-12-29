# Candidate D — heat-method intrinsic field with distributed redundancy

**Status:** D0 heat descriptor and bidirectional transfer benchmark implemented; exploratory real-mesh feasibility panel completed  
**Date:** 2026-12-29  
**Branch:** `research/topology-resilient-embedding`

## 1. Why a new candidate is justified

The expanded A/B/C amplitude-fidelity sweep completed 1,260 rows across Objects 03, 05, and 10. At both tested embedding amplitudes, none of A, B, or C reached the frozen 0.70 comparator in 60 scanner-noise trials per candidate, divisor, and noise level. Smoothing and vertex-cluster decimation also remain unresolved.

The three prototypes do not provide three independent geometric foundations:

- A constructs a field from graph-edge geodesic distance to an intrinsic seed set.
- B constructs local patches from graph-edge geodesic distances to farthest-point anchor sets.
- C combines a FEM spectral channel with a spatial patch channel; its patch construction inherits the same graph-distance sensitivity, and its current detector rejects changed indexed topology as inconclusive.

Increasing displacement amplitude alone is therefore not a sufficient next step.

## 2. Candidate D hypothesis

**Hypothesis:** replacing edge-path geodesics with heat-method distance fields, representing anchors as distributed surface regions rather than single indexed vertices, and spreading the keyed payload redundantly across multiple intrinsic channels may improve transfer across changes in tessellation and moderate sampling degradation.

This is a research hypothesis, not a claim that the heat method makes a watermark robust to smoothing, decimation, cropping, or adversarial removal.

The heat method is a suitable numerical foundation to investigate because it recovers approximate geodesic distance through two sparse elliptic solves and is formulated for triangle meshes and other discretizations. Its published analysis reports convergence under refinement and robustness to some poor discretizations and coordinate noise. These properties concern distance computation, not watermark survival; Candidate D must test the latter independently.

## 3. Proposed architecture

### Stage D0 — representation feasibility (first implementation)

Do not embed a watermark yet. Implement and measure a continuous-surface descriptor pipeline:

1. Construct the FEM Laplace–Beltrami stiffness operator and lumped area mass matrix.
2. Compute heat-method distance fields from source *regions* (area-weighted source distributions), not arbitrary single vertex indices.
3. Build several broad radial/heat-distance channels per source region.
4. Normalize channels with area-weighted statistics and evaluate them at deterministic area-weighted surface samples.
5. Transfer candidate samples to the reference surface using the existing triangle-surface correspondence machinery.
6. Compare descriptor fields after vertex reordering, linear subdivision, remeshing, controlled decimation, smoothing, and scanner-like noise.
7. Report registration/correspondence quality separately from descriptor similarity. Missing overlap or poor correspondence must produce an explicit inconclusive state.

The D0 gate is deliberately prior to watermark embedding: if the unmarked intrinsic descriptors do not transfer reliably across tessellation changes, embedding redundancy will not rescue the representation.

### Stage D1 — stable anchor regions

Investigate a small set of anchor *regions* defined by stable intrinsic descriptors. Avoid resolving geometric symmetries with vertex-index tie-breaks. Preserve equally valid anchor hypotheses and evaluate assignment ambiguity explicitly.

Candidate anchor strategies to compare:

- area-centroid neighbourhoods ranked by rotation-invariant local descriptors;
- extrema or quantile regions of smoothed intrinsic scalar descriptors;
- multi-source regions selected by intrinsic farthest-point coverage, with set-valued ties.

No anchor strategy is accepted merely because it works on a synthetic sphere. It must be evaluated on the real-mesh inventory and on remeshed copies.

### Stage D2 — redundant keyed embedding

Only after D0/D1 pass:

- derive a keyed payload from a cryptographically secure pseudorandom generator;
- encode it with an error-correcting code and distribute code symbols across spatially separated intrinsic channels;
- embed low-amplitude, signed normal offsets modulated by the continuous intrinsic channels;
- preserve channel and region identity in an authenticated, encrypted research keyfile;
- retain A/B/C as fixed baselines and do not alter production embedding or audit paths.

The redundancy is intended to tolerate loss of some regions; it does not guarantee resistance to deliberate removal. The code must report erasures and uncertainty rather than force a match when insufficient regions survive.

### Stage D3 — detector

- register and establish surface overlap independently of watermark scoring;
- evaluate each channel only where correspondence confidence and bidirectional coverage permit;
- compute soft per-channel evidence and decode the error-correcting payload;
- report decoded-bit confidence, surviving channel count, overlap, and registration residual;
- use three verdicts: MATCH, NO MATCH, INCONCLUSIVE;
- keep the threshold frozen until development and independent held-out controls support calibration.

## 4. Falsifiable research questions

1. Do heat-method fields sampled on the same underlying surface agree more closely after subdivision and remeshing than the existing graph-geodesic fields?
2. Do region-based sources reduce sensitivity to vertex sampling and anchor relocation?
3. Does the descriptor remain discriminative on unrelated objects and wrong keys?
4. Does spatial redundancy plus error correction recover payloads when a controlled fraction of surface regions is removed?
5. What is the distortion/recovery trade-off under smoothing, decimation, and scanner-like noise?
6. Can partial-overlap registration distinguish a true surviving fragment from a geometrically similar unrelated surface?

## 5. D0 benchmark protocol

Use the same uploaded mesh inventory and preserve source object identity. Start with Objects 03, 05, and 10 for debugging, then expand to all eligible connected meshes and separately handle fragmented Objects 06–08 and 11.

For each source mesh, compare the descriptor on:

- exact source and vertex permutation;
- linear subdivision;
- at least two independent remeshing methods;
- decimation at predefined reduction levels;
- Taubin smoothing at predefined iteration counts;
- Gaussian coordinate noise at 0.001, 0.002, and 0.005 times mean edge length;
- controlled crops at predefined retained-area fractions.

Use multiple independent transformation seeds. Measure both reference-to-candidate and candidate-to-reference surface coverage. Report descriptor correlation, rank stability, anchor-set stability, runtime, memory, and failure/inconclusive rates. Do not mix transformed copies of one object across development and held-out object splits.

Pre-register the transformations, random seeds, descriptor settings, and acceptance criteria before inspecting the final held-out results.

## 6. Explicit acceptance gates

D0 does not pass merely because a single synthetic subdivision test succeeds. It must show:

- deterministic output under vertex/face reordering;
- finite, well-conditioned operators on supported meshes;
- stable descriptor transfer across multiple remeshing algorithms and independent seeds;
- a measured improvement over A/B on the same cases, with confidence intervals;
- no unexplained high descriptor similarity on unrelated-object controls;
- explicit failure/inconclusive behavior for disconnected, degenerate, or insufficient-overlap inputs.

D1, D2, and D3 remain blocked until D0 passes. No default amplitude, production API, GUI, or keyfile format is changed by this research phase.

## 7. Known risks and limitations

- The heat method is still a discretized PDE solver. Mesh quality, boundary conditions, topology, and operator construction affect results.
- A stable geodesic distance field does not by itself provide stable cross-mesh anchor identity or point correspondence.
- Intrinsic descriptors can be ambiguous on symmetric or near-symmetric objects.
- Smoothing changes the underlying geometry, not only the sampling; no intrinsic method can be assumed invariant to arbitrary smoothing.
- Decimation can erase narrow structures and local regions.
- Cropping removes information and requires an explicit minimum-overlap policy.
- Error-correcting codes tolerate bounded erasures/errors; they do not prevent an informed attacker from estimating and removing a watermark.
- A successful engineering benchmark does not establish archaeological forensic validity or legal proof of ownership.

## 8. References

- Crane, K., Weischedel, C., & Wardetzky, M. (2013). *Geodesics in Heat: A New Approach to Computing Distance Based on Heat Flow*. ACM Transactions on Graphics, 32(5). https://doi.org/10.1145/2516971.2516977
- Crane, K., Weischedel, C., & Wardetzky, M. (2017). *The Heat Method for Distance Computation*. Communications of the ACM, 60(11), 90–99. https://doi.org/10.1145/3131280
- Crane, K. et al. *The Heat Method for Distance Computation* — project notes discuss intrinsic Laplace operators and their improved behavior on low-quality meshes: https://www.cs.cmu.edu/~kmcrane/Projects/HeatMethod/

**Interpretation boundary:** the cited work supports investigating heat-method geodesic computation as a numerical representation. It does not validate Candidate D or establish robustness of a watermarking system.


## 9. Implementation progress

The initial D0 numerical primitive now exists in `heat_method.py`. It
implements the cotangent FEM heat solve and Poisson recovery for a connected
triangle mesh. Its focused unit suite passes seven tests covering sphere
geodesic approximation, retained-vertex subdivision transfer, vertex
permutation, input validation, and scale covariance.

This is only the distance solver. The next required implementation is a
remesh-stable source-region selector and continuous surface descriptor
sampler, followed by paired source/candidate tests on the uploaded real meshes.
The current six unit tests do not test remeshing, decimation, smoothing, noise,
cropping, watermark embedding, or detection.


## 10. D0 implementation and exploratory real-mesh findings

The first descriptor pipeline is implemented in `heat_descriptor.py`. It
uses six area-weighted PCA-extremal source patches. Opposite extrema are used
together so the arbitrary sign of each PCA eigenvector does not change the
source set. The PCA frame is rejected when principal eigenvalues are too close.
The PCA anchor is extrinsic; only the subsequent heat-distance field is
intrinsic. This is a deliberate baseline and a known limitation.

The PCA covariance is integrated exactly over each piecewise-planar triangle,
rather than estimated from vertex samples. This avoids making the global frame
depend unnecessarily on the current vertex sampling density. The distributed
source density is then passed to the heat solver. Only one Poisson gauge vertex
is pinned; pinning every vertex in the source support would create a flat
zero-distance plateau whose boundary changes with tessellation.

The descriptor is area-normalized, area-mean-centered, and area-RMS-normalized.
Cross-mesh comparison uses deterministic area-weighted samples, exact
closest-triangle projection, separate reference-to-candidate and
candidate-to-reference coverage, and a conservative minimum directional
correlation. The correlation is withheld unless both directions have at least
80% of samples inside the configured projection-distance gate. No rigid
registration is performed.

### Exploratory panel

Objects 03, 05, and 10 were tested with vertex permutation, linear
subdivision, Gaussian coordinate noise at 0.001/0.002/0.005 mean-edge
length, Taubin smoothing at 5/20 iterations, vertex-cluster decimation at
25/50/70%, and a one-sided half-surface crop.

Observed ranges across the three objects:

- Vertex permutation: correlation approximately 1.000.
- Linear subdivision: 0.928–0.948.
- Gaussian noise: approximately 0.999994 or higher at the tested levels.
- Taubin smoothing: 0.99987 or higher.
- 25% vertex-cluster decimation: 0.990–0.994.
- 50% vertex-cluster decimation: 0.976–0.989.
- 70% vertex-cluster decimation: 0.966–0.989, with directional coverage
  falling to approximately 0.86–0.93.
- A 50% one-sided crop retained approximately 0.48–0.52 reference-to-candidate
  coverage and correctly withheld the conservative descriptor score.

These figures measure transfer of an unmarked scalar descriptor, not
watermark survival, ownership detection, or forensic reliability. Linear
subdivision is not an independent remeshing method, and vertex clustering is
not quadric-error decimation. The current benchmark assumes aligned meshes.

### D0 interpretation and remaining gates

The results justify continuing to test this representation. They do not yet
justify D1 anchor finalization or D2 watermark embedding. The PCA frame is
extrinsic and may be ambiguous on symmetric objects; disconnected meshes are
currently unsupported; and no independent remeshing algorithm or rigid
registration has been tested. The next step is to add independent remeshing
and pose-alignment experiments, test descriptor discrimination on unrelated
objects and wrong anchor hypotheses, and expand beyond these three meshes.


The reproducible runner `benchmarks/run_candidate_d0_descriptor.py` completed
36 rows (3 exact reference rows plus 33 transformed cases) with zero case
errors on the local uploaded-mesh inventory. The recorded output uses 500
area-weighted samples per comparison and one deterministic transformation
seed per case; it is an exploratory pilot, not a repeated-trial statistical
study. Raw JSON/CSV are retained as local experiment artifacts and can be
regenerated with the documented command.


## 11. D0.1 implementation and pilot (2026-12-29)

D0.1 adds an intrinsic-Delaunay cotangent heat operator, a separately measured PCA/surface-ICP registration path, unrelated-object controls, and an optional VTK quadric-error edge-collapse decimation baseline. The intrinsic operator flips non-Delaunay interior edges using intrinsic lengths obtained by unfolding adjacent triangles; it does not change the original embedded vertex positions.

On Objects 03, 05, and 10, same-surface correlations between cotangent and intrinsic-Delaunay descriptors were 0.999981–0.999994. This gives no evidence that the intrinsic-Delaunay variant improves descriptor transfer on this small panel. A known rigid-pose/translation/uniform-scale test produced approximately 1.0 descriptor correlation and full bidirectional coverage. Three unrelated-object controls produced only 0–1% bidirectional coverage, so conservative correlations were withheld rather than treating missing overlap as a match or a rejection.

An independent vtkQuadricDecimation edge-collapse experiment at 50% face reduction produced conservative descriptor correlations of 0.9837, 0.9898, and 0.9732 for Objects 03, 05, and 10, respectively, with full bidirectional coverage. This screen used 300 deterministic samples and exact closest-triangle surface projection. It is an encouraging single-setting pilot, not a robustness estimate.

The full local suite passed 85 tests. D0 remains open: no independent isotropic remeshing/reconstruction, repeated-seed confidence intervals, held-out object panel, or watermark embedding/detection has been completed. The cotangent operator remains the baseline; intrinsic-Delaunay remains an alternative research operator. D1/D2 remain blocked. See the [Candidate D0.1 pilot report](../../benchmarks/candidate-d0.1-pilot-2026-12-29.md) for methods and limitations.
