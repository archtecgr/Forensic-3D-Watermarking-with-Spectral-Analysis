# Triangle-surface correspondence milestone — 2026-12-28

## Objective and fixed protocol

This milestone adds an opt-in triangle-surface audit path to address the vertex correspondence failures exposed by decimation, subdivision, remeshing, and partial overlap.

- Correlation threshold remained **0.70** in every experiment.
- All new embeddings used the opt-in consistent FEM mass path and authenticated v3 keyfiles.
- The GUI and default API remain on the existing vertex/lumped-mass path.
- The original main branch was not changed; the PR remains draft and unmerged.

## Implementation

- Area-weighted surface centroid and RMS-radius normalization, invariant to linear subdivision of an unchanged triangle surface.
- Surface ICP using area-weighted principal-frame hypotheses and point-to-triangle projections.
- Barycentric projection of reference vertices onto candidate triangles.
- Bidirectional reference-to-candidate and candidate-to-reference coverage checks.
- Confidence-weighted displacement projection into the stored spectral basis.
- Exact radius-bounded point-to-triangle queries for ordinary meshes.
- For large or highly fragmented meshes, a 16-nearest-triangle-centroid local search is used for scalability. The result exposes `correspondence_approximate=True`; this local search is not a global exact-nearest guarantee.
- The existing vertex method remains available for side-by-side comparison using `run_audit(..., correspondence_method="vertex")` or `"surface"`.

The topology benchmark runner now accepts `--methods vertex,surface` and runs both methods against the same candidate/keyfile.

## Object 03 real-mesh topology probes

Source mesh: 19,307 vertices and 38,638 faces. One v3 watermark was embedded into the uploaded source mesh. All transformations below derive from that marked copy.

| Candidate | Verdict | Correlation | ICP residual | Reference / candidate coverage | Search |
|---|---:|---:|---:|---:|---|
| Exact marked baseline | MATCH | 0.999070 | 0.000006 | 100% / 100% | Exact |
| Vertex-cluster decimation, ~25% reduction | NO MATCH | -0.433246 | 0.000625 | 100% / 100% | Exact |
| Vertex-cluster decimation, ~50% reduction | NO MATCH | -0.544760 | 0.001018 | 100% / 100% | 16-centroid |
| Vertex-cluster decimation, ~70% reduction | NO MATCH | -0.554717 | 0.001649 | 100% / 100% | 16-centroid |
| Linear subdivision | MATCH | 0.884115 | 0.000006 | 100% / 100% | 16-centroid |
| Taubin smoothing, 5 iterations | NO MATCH | 0.281002 | 0.001089 | 100% / 100% | Exact |
| Taubin smoothing, 20 iterations | NO MATCH | -0.101730 | 0.000794 | 100% / 100% | Exact |
| Half-space crop | INCONCLUSIVE | — | 0.117662 | 0% / 0% | Registration gate |

The main improvement is subdivision: a candidate with a different tessellation now matches at the unchanged threshold. Decimation still destroys or obscures the embedded signal even when geometric surface overlap is excellent. Smoothing also remains a negative result. Cropping cannot be reliably registered by the current global surface ICP and is reported as inconclusive rather than a negative watermark finding.

## Repeated scanner-like Gaussian noise

Twenty independent noise realizations per amplitude were tested through the full surface audit path on Object 03. Noise standard deviation is expressed as a fraction of mean unique-edge length.

| Noise σ / mean edge | False rejects | Median correlation | Observed range |
|---:|---:|---:|---:|
| 0.001 | 0/20 | 0.990608 | 0.981358–0.998154 |
| 0.002 | 0/20 | 0.983817 | 0.963024–0.989840 |
| 0.005 | 0/20 | 0.881284 | 0.724710–0.967747 |
| 0.010 | 14/20 | 0.616774 | 0.256903–0.891474 |

This is a useful improvement over the earlier single-seed nearest-vertex noise probe. It is still one mesh, one watermark configuration, and isotropic Gaussian noise. It is not a scanner specification or population-level false-reject estimate. The 0.005 case has only a modest minimum margin above 0.70.

## Large fragmented-mesh v3 ICP probes

Vertex-order permutation checks were repeated through the surface audit path. These preserve geometry and topology apart from index order; they are not remeshing tests.

| Object | Vertices | Verdict | Correlation | ICP residual | Bidirectional coverage | Approximate search | Time |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 07 | 68,810 | MATCH | 0.998998 | 4.0e-8 | 100% / 100% | Yes | 25.42 s |
| 08 | 72,962 | MATCH | 0.998954 | 7.0e-8 | 100% / 100% | Yes | 20.31 s |
| 11 | 71,452 | MATCH | 0.999574 | 1.5e-7 | 100% / 100% | Yes | 22.39 s |

## Tests and interpretation

- Local test suite: **25 passed**.
- New tests cover triangle projection and barycentric coordinates, bidirectional surface coverage, bounded-distance behavior, area-normalization invariance under subdivision, and full v3 positive/negative/subdivision audits.
- The surface path is promising for tessellation changes and moderate Gaussian noise on this test object.
- It does not solve watermark survival under decimation or smoothing, and it does not yet support reliable partial-overlap registration.
- The 16-centroid search on large meshes is explicitly approximate and should be validated against exact queries on representative manageable meshes before being relied upon.

## Next engineering work

1. Improve partial-overlap registration with robust trimmed surface ICP and explicit overlap hypotheses.
2. Investigate why decimation removes the signal despite 100% measured geometric surface coverage; consider topology-independent signal encoding/transfer rather than lowering the correlation threshold.
3. Test remeshing and voxel reconstruction with repeated trials and multiple objects.
4. Compare the 16-centroid local search against exact triangle queries on held-out meshes and report its distance error distribution.
5. Keep threshold 0.70 frozen and consistent-mass embedding opt-in until independent held-out evidence supports any change.

These are engineering observations on user-supplied meshes, not archaeological provenance validation. The uploaded archives do not establish that the models are independent physical artefacts, and the watermark was freshly embedded for these experiments. No conclusion about authenticity, ownership, chain of custody, legal reliability, or courtroom admissibility is supported.
