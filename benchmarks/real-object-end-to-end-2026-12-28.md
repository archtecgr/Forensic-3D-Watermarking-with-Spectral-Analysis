# Real-mesh end-to-end engineering pilot — 28 December 2026

## Scope and safeguards

The 11 supplied OBJ archives were parsed using the repository's geometry-only OBJ parser. For this controlled experiment, a fresh watermark was embedded into each unmarked source mesh using the current branch implementation (10 spectral coefficients per object; safety divisor 1000). A temporary benchmark-only password was used to protect generated v2 keyfiles. The full `run_audit` path was exercised on exact marked meshes, rigidly transformed and uniformly scaled copies, unmarked originals, wrong-payload keyfiles, and Gaussian-noise perturbations. One additional vertex-order permutation test exercised the ICP/nearest-neighbour path on Object 02.

**This is an engineering self-consistency pilot, not archaeological provenance validation.** The archives have generic `model.obj` names and no source URLs, collection records, scan/acquisition metadata, licences, or proof that the 11 files represent 11 independent physical artefacts. The watermarks in this experiment were newly embedded by us; this does not authenticate any pre-existing model or establish archaeological ownership.

## Geometry inventory

| Object | Vertices | Faces | Boundary edges | Components |
|---:|---:|---:|---:|---:|
| 01 | 101,274 | 202,556 | 0 | 1 |
| 02 | 45,097 | 90,193 | 3 | 1 |
| 03 | 19,307 | 38,638 | 0 | 1 |
| 04 | 83,867 | 167,734 | 0 | 1 |
| 05 | 19,683 | 39,366 | 0 | 1 |
| 06 | 43,467 | 76,647 | 9,925 | 234 |
| 07 | 68,810 | 121,194 | 15,760 | 393 |
| 08 | 72,962 | 125,929 | 18,953 | 577 |
| 09 | 60,886 | 121,768 | 0 | 1 |
| 10 | 19,377 | 38,754 | 0 | 1 |
| 11 | 71,452 | 120,928 | 20,740 | 682 |

No non-manifold edges, isolated vertices, or degenerate triangles were found by the same OBJ-index interpretation used by the application. Objects 06–08 and 11 are fragmented and/or open-boundary meshes; Objects 01–05 and 09–10 are single-component in this parser.

## Full audit results at correlation threshold 0.70

| Probe | Result |
|---|---:|
| Exact marked meshes | 11/11 MATCH |
| Rigid rotation + translation + uniform scale | 11/11 MATCH |
| Unmarked source controls | 11/11 NO MATCH |
| Wrong-payload key controls | 11/11 NO MATCH |
| Gaussian noise at 0.5× displacement scale (single seed/object) | 11/11 MATCH |
| Gaussian noise at 1× displacement scale (single seed/object) | 10/11 MATCH; Object 06 rejected at 0.6913 |
| Gaussian noise at 2× displacement scale (single seed/object) | 11/11 MATCH (stress only; excluded from error rates) |
| Vertex-order permutation with ICP, Object 02 | MATCH; correlation 0.99961, ICP residual 3.74e-6, p95 correspondence distance 1.22e-5, unique coverage 100%, 5.30 s |

Across the primary positive set (exact, rigid-scale, 0.5× noise, 1× noise, plus one ICP reorder probe), 44/45 passed and one was rejected (2.22%). The 95% Wilson interval for the false-reject proportion is approximately 0.39%–11.57%. Across 22 negative controls (unmarked and wrong-key for each object), there were 0 false accepts; the 95% Wilson upper bound is approximately 14.87%. These intervals are wide because the number of independent source objects is small, and the transformed/noise variants are repeated conditions on the same objects rather than independent specimens.

The highest wrong-key correlation was 0.6150 (Object 06), below the fixed 0.70 threshold by 0.085. The threshold was not changed.

## Repeated noise sensitivity: Object 06

Object 06 has 43,467 vertices, 76,647 faces, 9,925 boundary edges, and 234 connected components. To avoid relying on one random perturbation, 20 independent Gaussian noise realizations were evaluated at each amplitude using the complete audit path:

| Noise amplitude | False rejects | Observed FR rate | 95% Wilson interval |
|---:|---:|---:|---:|
| 0.5× | 3/20 | 15.0% | 5.2%–36.0% |
| 1× | 5/20 | 25.0% | 11.2%–46.9% |
| 2× | 9/20 | 45.0% | 25.8%–65.8% |

The results are variable and not monotonic: noise realizations at the same amplitude can either preserve or suppress the keyed correlation. At 0.5×, 3/20 were rejected; at 1×, 5/20; at 2×, 9/20. This is a clear robustness limitation for fragmented/open-boundary geometry and should be investigated before making claims about noise tolerance. These 60 trials are repeated perturbations of one mesh, not 60 independent objects.

## Interpretation and next work

1. The full pipeline now completes on all 11 supplied geometries for the exact, transformed, unmarked, and wrong-key probes; the fragmented-mesh spectral solver is no longer blocked at Object 06.
2. The ICP/nearest-neighbour branch has been demonstrated on one vertex-reordered case (Object 02) only. It still needs broader tests, especially with partial overlap, remeshing, decimation, smoothing, cropping, and scanner-specific noise.
3. Object 06 has material noise sensitivity. Do not lower the threshold to rescue it: wrong-key score 0.6150 is not far from 0.70, and threshold calibration requires a separate development dataset.
4. Obtain provenance metadata and verify whether the 11 uploads are independent physical objects. Split training/development/held-out data by physical artefact, not by mesh file or transformed copy.
5. For a credible false-accept estimate, evaluate thousands of independent negative physical objects or justify a more suitable hierarchical statistical design. The current 22 negative controls are far too few.
6. Add topology-changing attacks and pre-register acceptance criteria, then freeze the threshold before a held-out evaluation.

**Conclusion:** the code now demonstrates promising self-consistency on the supplied mesh geometries, including fragmented objects, but Object 06's repeated noise failures and the very small negative-control sample prevent any forensic reliability or archaeological provenance claim. Keep the PR draft and do not merge on the basis of this pilot alone.
