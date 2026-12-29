# Candidate D0.1 — intrinsic operator, registration, and independent decimation pilot

**Date:** 2026-12-29  
**Branch:** research/topology-resilient-embedding  
**Status:** exploratory D0.1 implementation and pilot; D0 acceptance gate remains open

## Scope

This milestone extends the D0 continuous-surface descriptor feasibility study. It still does **not** embed, corrupt, or decode a watermark. The experiments cover:

1. A research intrinsic-Delaunay cotangent FEM heat operator, compared with the existing cotangent operator.
2. A separate PCA-based rigid-pose registration baseline with proper-rotation hypotheses.
3. Unrelated-object controls after geometric alignment.
4. An independent quadric-error edge-collapse decimation baseline using VTK, distinct from the earlier custom vertex-cluster decimator.

The real-mesh panel remains Objects 03, 05, and 10 only.

## Implementation

### Intrinsic-Delaunay operator

The new intrinsic_delaunay.py module flips non-Delaunay interior edges. New diagonal lengths are calculated in the flat unfolding of adjacent triangles, rather than from the 3-D chord between opposite vertices. The intrinsic triangle lengths are used to construct local 2-D triangle coordinates, the cotangent stiffness operator, lumped area mass, heat solve, and Poisson recovery.

The implementation is research-only. It supports connected manifold triangle meshes, retains boundary edges, rejects non-manifold edges, and uses deterministic batches of non-overlapping flips. It does not modify the original embedded vertex positions.

### Registration

The new candidate_d01.py module provides two explicit registration modes:

- surface_icp: existing triangle-surface ICP refinement, retaining viable geometric hypotheses.
- pca: area-integrated PCA frame alignment, considering the four proper-rotation sign combinations. Near-degenerate PCA frames are rejected rather than arbitrarily resolved.

Surfaces are normalized using area centroid and area RMS radius, removing translation and uniform scale without whitening away aspect ratio. Registration residuals are kept separate from descriptor correlation. For the real-mesh screening panel, PCA residuals are trimmed symmetric nearest-vertex distances on deterministic samples; they are not exact continuous surface residuals.

The unrelated-object panel scores only the geometrically lowest-residual PCA hypothesis. It does not choose the pose by maximizing descriptor correlation. Descriptor comparison uses exact closest-triangle surface projection.

### Independent topology-changing method

The new remeshing.py module provides an optional VTK adapter for vtkQuadricDecimation, a quadric-error edge-collapse method. It is separate from the custom vertex-cluster decimator used in D0. The dependency is optional and listed in requirements-research.txt; it is not added to production dependencies.

## Results

### Operator agreement on unchanged surfaces

Area-weighted samples were taken at identical triangle/barycentric locations on each source surface. The correlation between the cotangent and intrinsic-Delaunay descriptor fields was:

| Object | Correlation |
|---|---:|
| 03 | 0.999981 |
| 05 | 0.999991 |
| 10 | 0.999994 |

The operators therefore produce nearly identical descriptors on these three unchanged meshes. This is not evidence that the intrinsic-Delaunay operator improves robustness. Its numerical behavior and runtime still need broader evaluation.

### Known rigid pose + uniform scale

Each object was transformed by a deterministic rigid rotation, translation, and uniform scale. PCA registration returned four proper-rotation hypotheses for each object. The best geometrically ranked hypothesis achieved:

- descriptor correlation: approximately 1.000 for both operators;
- bidirectional projection coverage: 1.000 in both directions;
- trimmed symmetric nearest-vertex residual: approximately 0.055–0.057 in normalized units at 500 sampled vertices.

The non-zero residual is a sparse-sample nearest-vertex statistic, not evidence of residual pose error at that magnitude. The scalar field was reused under the known rigid transform in this real-mesh registration panel so that this experiment isolates pose registration and field transfer. Separate unit tests recompute the descriptor after rotation and test PCA registration on a transformed synthetic mesh.

### Unrelated-object controls

Three pairwise controls were evaluated: 03↔05, 03↔10, and 05↔10. After PCA alignment, bidirectional coverage remained extremely low (0–1%). The conservative descriptor correlation was therefore withheld in all three cases.

This is the correct inconclusive behavior when the surfaces do not overlap sufficiently. It is **not** a measured false-accept rate, and the panel is too small to establish object-level discrimination.

### VTK quadric-error decimation

Each source mesh was decimated to approximately 50% of its original face count using vtkQuadricDecimation. Descriptor transfer was evaluated with 300 deterministic area-weighted samples and exact closest-triangle surface projection.

| Object | Source faces | Decimated faces | Conservative correlation | Bidirectional coverage |
|---|---:|---:|---:|---:|
| 03 | 38,638 | 19,318 | 0.9837 | 1.000 / 1.000 |
| 05 | 39,366 | 19,682 | 0.9898 | 1.000 / 1.000 |
| 10 | 38,754 | 19,376 | 0.9732 | 1.000 / 1.000 |

These results are encouraging for descriptor transfer under this particular edge-collapse decimator. The triangle projection is exact within the existing spatial-index implementation, while the descriptor correlations remain Monte Carlo estimates from 300 area-weighted samples. One reduction setting, one seed, and three objects are insufficient for a general robustness claim.

## Reproduction

Run the operator, known-pose, and unrelated-object panel:

```bash
python benchmarks/run_candidate_d01.py \
  --input-dir /path/to/real_mesh_inventory \
  --out candidate-d01-results \
  --objects 3 5 10 \
  --samples 300
```

Run the independent QEM decimation panel separately for each object (VTK required):

```bash
python benchmarks/run_candidate_d01_qem.py \
  --input-dir /path/to/real_mesh_inventory \
  --out candidate-d01-qem-results \
  --object 3 --reduction 0.5 --samples 300
```

Repeat with --object 5 and --object 10. Install the optional dependency with:

```bash
pip install -r requirements-research.txt
```

## Validation

The full repository test suite passed locally: **85 tests**. New tests cover intrinsic edge flipping, sphere geodesic approximation, vertex-permutation invariance, PCA registration under rigid pose and scale, and optional VTK quadric decimation output validity.

The optional VTK benchmark is not part of the standard test dependency set. CI should continue to run the core and research tests without requiring VTK; the VTK-specific test skips when VTK is absent.

## Limitations and decision

D0.1 is a useful implementation milestone, but **D0 has not passed its acceptance gate**:

- only three connected real meshes were used;
- the cross-object panel withheld scores because overlap was insufficient;
- QEM was tested at one reduction level with one deterministic sampling seed;
- descriptor correlations are Monte Carlo estimates from a single 300-sample panel;
- no independent isotropic remeshing or scanner reconstruction has yet been evaluated;
- no repeated-trial confidence intervals or held-out object split exist;
- PCA anchoring/registration remains ambiguous for symmetric or near-symmetric objects;
- disconnected and non-manifold meshes remain unsupported by the intrinsic-Delaunay solver;
- no watermark payload has been embedded or detected.

**Decision:** retain the cotangent operator as the current descriptor baseline. Keep intrinsic-Delaunay as an alternative research operator, not a replacement. Continue D0 with multiple QEM reductions and seeds, a genuinely independent remeshing/reconstruction method, expanded object coverage, and a predeclared held-out cross-object discrimination panel. D1 anchor finalization and D2 redundant payload embedding remain blocked.
