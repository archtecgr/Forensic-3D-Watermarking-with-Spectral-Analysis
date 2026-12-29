# Candidate D0 — PCA-region heat descriptor transfer pilot

**Date:** 2026-12-29  
**Branch:** `research/topology-resilient-embedding`  
**Status:** exploratory descriptor-feasibility result; no watermark embedding or detection

## Objective

Test whether a heat-method scalar field can be recomputed consistently on different tessellations or mildly altered versions of the same surface. This stage deliberately tests the *unmarked representation* before designing a redundant watermark payload.

## Method

The descriptor uses six area-weighted PCA-extremal source patches (both extrema on each of three principal axes). The PCA covariance is integrated exactly over each piecewise-planar triangle, avoiding a vertex-sampling estimate. Near-degenerate principal spectra are rejected instead of assigning unstable axes. The anchor construction is extrinsic; the heat-distance field itself is intrinsic.

The heat solver uses a cotangent FEM stiffness matrix, lumped area mass matrix, heat diffusion, normalized negative heat gradient, and a Poisson recovery solve. A single Poisson gauge vertex is pinned; the distributed source density determines the distance basin.

The distance field is divided by the square root of surface area, then area-mean-centered and area-RMS-normalized. Candidate and reference fields are compared with deterministic area-weighted samples and exact closest-triangle projection in both directions. The conservative correlation is the minimum of the two directional correlations and is withheld unless both directions have at least 80% valid coverage. The projection gate is 0.15 times the reference mean edge length. Meshes are assumed aligned; no rigid registration is applied.

## Dataset and protocol

| Object | Vertices | Faces |
|---|---:|---:|
| 03 | 19,307 | 38,638 |
| 05 | 19,683 | 39,366 |
| 10 | 19,377 | 38,754 |

The reproducible runner processed 36 rows: three exact-reference rows and 33 transformed cases. Each transformed case used 500 deterministic area-weighted samples and one deterministic transformation seed. There were zero case errors.

Transformations included vertex permutation, linear subdivision, Gaussian coordinate noise at 0.001/0.002/0.005 mean-edge length, Taubin smoothing at 5/20 iterations, vertex-cluster decimation at 25/50/70%, and a one-sided half-surface crop.

## Results

Ranges below are across the three objects. Correlation is descriptor transfer, not a watermark detection score.

| Transformation | Conservative descriptor correlation | Bidirectional coverage / observation |
|---|---:|---|
| Vertex permutation | 1.000 | 1.000 / 1.000 |
| Linear subdivision | 0.928–0.948 | 1.000 / 1.000 |
| Gaussian noise, 0.001 edge | 1.000 (≥0.9999997) | 1.000 / 1.000 |
| Gaussian noise, 0.002 edge | 1.000 (≥0.9999990) | 1.000 / 1.000 |
| Gaussian noise, 0.005 edge | 1.000 (≥0.9999948) | 1.000 / 1.000 |
| Taubin smoothing, 5 iterations | 0.99987–0.99998 | 1.000 / 1.000 |
| Taubin smoothing, 20 iterations | 0.99997–0.99999 | 1.000 / 1.000 |
| Vertex-cluster decimation, 25% | 0.990–0.994 | ≥0.990 / ≥0.988 |
| Vertex-cluster decimation, 50% | 0.976–0.989 | ≥0.940 / ≥0.960 |
| Vertex-cluster decimation, 70% | 0.966–0.989 | 0.868–0.918 / 0.860–0.928 |
| One-sided half-surface crop | withheld | reference→candidate 0.480–0.516; candidate→reference 1.000 |

The crop result is important: the candidate fragment lies on the reference surface, so candidate-to-reference coverage is near 100%, but approximately half of the reference surface is missing. The conservative descriptor score is therefore withheld as insufficient-overlap rather than presented as a match.

## Interpretation

The PCA-region heat descriptor is promising as a *surface representation*: it is invariant to vertex ordering, transfers reasonably well after linear subdivision, and remains highly correlated under the tested noise, smoothing, and vertex-cluster decimation. This supports continuing D0 work.

It does **not** show that a watermark survives these transformations. The descriptor is recomputed independently on each altered mesh; no payload has been embedded, corrupted, or decoded. Very high descriptor correlation is not evidence of ownership, key discrimination, false-accept control, or forensic reliability.

## Limitations

- Only three connected meshes were evaluated.
- One deterministic seed per transformation; no repeated-trial confidence intervals.
- Linear subdivision is not an independent remeshing algorithm.
- Vertex clustering is an approximate decimator, not quadric-error decimation.
- PCA anchors are extrinsic and can be ambiguous on symmetric or near-symmetric shapes; ambiguous frames are rejected.
- The current comparison assumes aligned surfaces and does not perform rigid registration.
- No disconnected-mesh support, adversarial editing, scanner reconstruction, or watermark embedding/detection has been tested.
- The cotangent operator is not yet intrinsic-Delaunay corrected; poor-quality triangulations require a dedicated robustness comparison.

## Next gate

Before Candidate D1 anchor finalization or D2 embedding:

1. Compare direct cotangent and intrinsic-Delaunay heat operators on poor-quality and independently remeshed surfaces.
2. Add at least one independent remeshing pipeline and rigid registration with separate correspondence-quality reporting.
3. Test descriptor discrimination across unrelated objects and competing anchor hypotheses.
4. Expand the object set, include fragmented/open-boundary meshes where supported, and repeat transformations with independent seeds.
5. Predeclare acceptance criteria and keep a held-out object split.

## References

- Crane, K., Weischedel, C., & Wardetzky, M. (2013). *Geodesics in Heat: A New Approach to Computing Distance Based on Heat Flow*. ACM Transactions on Graphics, 32(5). https://doi.org/10.1145/2516971.2516977
- Crane, K., Weischedel, C., & Wardetzky, M. (2017). *The Heat Method for Distance Computation*. Communications of the ACM, 60(11), 90–99. https://www.cs.cmu.edu/~kmcrane/Projects/HeatMethod/
- The heat-method project notes recommend intrinsic Laplace operators for improved behavior on low-quality triangle meshes: https://www.cs.cmu.edu/~kmcrane/Projects/HeatMethod/

**Evidence boundary:** these results justify further representation research only. Candidate D is not yet a watermarking method, production feature, or forensic tool.
