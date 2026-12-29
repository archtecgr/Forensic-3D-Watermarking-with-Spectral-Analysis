# Candidate B — keyed local-patch real-mesh pilot (2026-12-29)

## Scope

This exploratory local reproduction evaluates Candidate B's multiple-anchor geodesic patch field on uploaded Objects 03, 05, and 10. All three are connected meshes in this pilot. Candidate B uses eight intrinsic anchor sets, four radial patch channels per anchor, area-weighted pivoted QR, and key-derived coefficients. The effective basis rank was 32 on each object. The embedding amplitude used the research default safety divisor 1000 and the decision threshold remained 0.70.

As with Candidate A, this is a standalone local reproduction of the research equations and exact triangle-projection scoring, not a production audit or the GitHub Actions test suite. It is not archaeological validation.

## Exact and wrong-key controls

| Object | Vertices | Faces | Exact marked correlation | Max raw score across 24 wrong keys |
|---:|---:|---:|---:|---:|
| 03 | 19,307 | 38,638 | 0.999696 | 0.384234 |
| 05 | 19,683 | 39,366 | 0.998237 | 0.290500 |
| 10 | 19,377 | 38,754 | 0.998845 | 0.248840 |

All three exact marked controls exceeded 0.70. Across 72 wrong-key controls, the highest observed raw correlation was 0.384234. This is a finite pilot panel, not a false-accept-rate estimate or cryptographic security proof.

## Topology changes on Object 03

| Candidate transformation | Candidate vertices | Raw correlation |
|---|---:|---:|
| Linear subdivision | 77,264 | 0.999771 |
| Taubin smoothing, 5 iterations | 19,307 | 0.030378 |
| Taubin smoothing, 20 iterations | 19,307 | 0.004645 |
| Vertex-cluster decimation, about 25% reduction | 14,480 | 0.052429 |
| Vertex-cluster decimation, about 50% reduction | 9,653 | 0.019803 |
| Vertex-cluster decimation, about 70% reduction | 5,792 | 0.006718 |

Linear subdivision preserved the signal. Smoothing and vertex-cluster decimation suppressed it far below the frozen threshold. Decimation was a deterministic vertex-clustering approximation, not quadric-error decimation.

## Scanner-like noise on Object 03

| Sigma / mean edge | Three correlations | False rejects |
|---:|---|---:|
| 0.001 | 0.266800, 0.277776, 0.262546 | 3/3 |
| 0.002 | 0.131016, 0.141005, 0.139206 | 3/3 |

At the default embedding amplitude, Candidate B also failed all three trials at sigma = 0.001 mean-edge length. Its median score in those trials was lower than Candidate A's corresponding pilot median (0.267 versus 0.346). The small sample does not establish a general comparison, but Candidate B is not presently a noise-robust replacement.

## Interpretation

Candidate B improves the observed finite wrong-key panel scores relative to Candidate A on these three meshes, while maintaining high exact-marked correlations and preserving linear-subdivision transfer. However, it does not solve the key topology-resilience problem: smoothing, decimation, and mild scanner-like noise suppress the signal. It is not ready to replace Candidate A, and neither candidate is suitable for production or forensic claims.

The pilot did not test real-mesh registration, cropping, voxel reconstruction, fragmented meshes, adversarial watermark removal, independent physical specimens, provenance, ownership, or chain of custody. No production defaults or thresholds were changed.

## CI status

Candidate B was added only on branch `research/topology-resilient-embedding`. The regression suite, including Candidate B's exact/negative, subdivision, disconnected-mesh, vertex-order, and 24-key panel tests, passed 40 tests on Python 3.10, 3.11, and 3.12 for commit `480f8dd6879a886bfb76696184dd01af8f82760d`. The existing synthetic benchmark job is separate from Candidate B.
