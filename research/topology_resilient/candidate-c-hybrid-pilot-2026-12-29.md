# Candidate C — hybrid spectral/spatial pilot (2026-12-29)

## Scope

Candidate C combines a low-frequency FEM spectral component with a spatial local-patch component. The patch field is projected out of the selected spectral eigenspace in the lumped-mass inner product, then its area-weighted RMS energy is balanced against the spectral channel. The prototype reports spectral, patch, and combined scores separately. This local pilot used uploaded Object 03 only and is a standalone reproduction of the hybrid equations; it is not the repository CI test or a production audit.

The pilot used 12 spectral coefficients, eight local-patch anchor sets, safety divisor 1000, and a frozen 0.70 exploratory comparator. The hybrid combined score has not been calibrated against the production detector.

## Exact and wrong-key controls

| Measure | Correlation |
|---|---:|
| Exact spectral channel | 1.000000 |
| Exact local-patch channel | 0.707107 |
| Exact combined channel | 1.000000 |
| Maximum spectral score across 24 wrong keys | 0.637200 |
| Maximum patch score across 24 wrong keys | 0.294623 |
| Maximum combined score across 24 wrong keys | 0.370472 |

The mass-inner-product cross-term between the spatial field and selected spectral eigenspace was approximately 1.9e-13, consistent with numerical orthogonality in this run. The wrong-key panel is finite and does not establish a population-level false-accept rate or cryptographic security.

## Scanner-like noise

| Sigma / mean edge | Spectral score range | Patch score range | Combined score range |
|---:|---:|---:|---:|
| 0.001 | 0.976947–0.995207 | 0.156392–0.163361 | 0.225987–0.229234 |
| 0.002 | 0.929597–0.972277 | 0.072701–0.081365 | 0.111549–0.123779 |
| 0.005 | 0.798792–0.938226 | 0.029293–0.047529 | 0.040741–0.063827 |

The spectral channel retained a high score in these trials, while the patch and combined scores fell below 0.70. Under the conservative verdict rule, this is **INCONCLUSIVE**, not a full hybrid match: one channel survives, but joint evidence does not.

## Topology probes

| Transformation | Candidate vertices | Patch score | Combined score | Spectral score |
|---|---:|---:|---:|---:|
| Linear subdivision | 77,264 | 0.745909 | 0.999604 | Not evaluated on changed topology |
| Taubin smoothing, 5 iterations | 19,307 | -0.045036 | -0.061968 | -0.241582 |
| Taubin smoothing, 20 iterations | 19,307 | -0.016306 | -0.021232 | -0.303842 |

Subdivision diagnostics were computed by projecting candidate vertices onto the reference surface; the current repository detector still returns INCONCLUSIVE for changed indexed topology. Smoothing suppressed all channels below the comparator. Decimation, cropping, voxel reconstruction, and fragmented meshes were not tested for Candidate C.

## Interpretation

Candidate C demonstrates that a spatial patch component can be made mass-orthogonal to the spectral subspace and that the two signals can be reported separately. It also exposes a limitation: scanner-like noise can leave the spectral channel intact while destroying the patch and combined evidence. The detector therefore reports INCONCLUSIVE rather than claiming a complete hybrid match. Smoothing still destroys the measured signal. Candidate C is a research prototype only and is not ready for production.

## CI and limitations

- Research branch: `research/topology-resilient-embedding`.
- Module: `research/topology_resilient/hybrid_watermark.py`.
- CI regression suite: 44 tests passed on Python 3.10, 3.11, and 3.12 for commit `1df798e86ed97a23a60d25d59699c1f87a98e9a6`. The existing synthetic benchmark job also completed successfully; it is separate from Candidate C.
- The local pilot is a standalone reproduction on one uploaded mesh; it is not a committed benchmark runner.
- The prototype requires unchanged indexed topology and aligned geometry, uses a plaintext sidecar, and has no real-mesh registration or adversarial validation.
- No production defaults, keyfile formats, or detection thresholds were changed.

No result here proves archaeological authenticity, provenance, ownership, chain of custody, or legal admissibility.
