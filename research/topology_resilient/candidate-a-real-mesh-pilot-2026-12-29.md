# Candidate A — real-mesh pilot (2026-12-29)

## Scope and method

This was an exploratory, local reproduction of the current research-branch Candidate A field-generation and aligned surface-projection equations. It used the three uploaded OBJ meshes Object 03, Object 05, and Object 10. OBJ parsing retained geometry-only vertex/face indices and triangulated polygon faces; all three meshes were single connected components in this pilot. The local pilot is not the GitHub Actions test suite and does not constitute a production or archaeological validation.

For each object, a keyed intrinsic field was generated with 16 effective channels, then embedded as a normal displacement using the current default `safety_divisor=1000`. Exact marked-mesh detection, unmarked controls, and 24 independently derived wrong keys were evaluated at the frozen 0.70 correlation threshold. Object 03 also received three independent Gaussian-noise trials at each of three noise levels. A separate amplitude sweep evaluated three noise trials at sigma = 0.001 mean-edge length while recording RMS and peak displacement.

## Results

| Object | Vertices | Faces | Exact marked correlation | Unmarked | Max raw score across 24 wrong keys |
|---:|---:|---:|---:|---|---:|
| 03 | 19,307 | 38,638 | 0.998662 | NO MATCH | 0.498933 |
| 05 | 19,683 | 39,366 | 0.999899 | NO MATCH | 0.570039 |
| 10 | 19,377 | 38,754 | 0.999613 | NO MATCH | 0.414703 |

All three exact marked controls exceeded 0.70. All three unmarked controls had zero signed-offset correlation. The 72 wrong-key raw correlations remained below 0.70; the highest observed was 0.570039. These are three meshes and a finite key panel, not a population-level false-accept estimate or a cryptographic security assessment.

### Topology changes on Object 03

| Candidate transformation | Candidate vertices | Raw correlation |
|---|---:|---:|
| Linear subdivision | 77,264 | 0.999287 |
| Taubin smoothing, 5 iterations | 19,307 | 0.016291 |
| Taubin smoothing, 20 iterations | 19,307 | 0.014586 |
| Vertex-cluster decimation, about 25% reduction | 14,481 | 0.085124 |
| Vertex-cluster decimation, about 50% reduction | 9,653 | 0.058534 |
| Vertex-cluster decimation, about 70% reduction | 5,793 | 0.029998 |

Linear subdivision preserved the signal in this test. Smoothing and all three decimation levels suppressed it far below the frozen 0.70 threshold. Decimation used a deterministic vertex-clustering approximation, not quadric-error decimation; the detector score used candidate vertices projected to the reference surface and did not impose a bidirectional coverage gate.

### Scanner-like noise on Object 03 at default amplitude

| Sigma / mean edge | Trials | Correlation range | Median | False rejects |
|---:|---:|---:|---:|---:|
| 0.001 | 3 | 0.337813–0.346872 | 0.345620 | 3/3 |
| 0.002 | 3 | 0.169819–0.176082 | 0.174611 | 3/3 |
| 0.005 | 3 | 0.064980–0.069815 | 0.068275 | 3/3 |

**Important negative result:** at the default amplitude, even sigma = 0.001 mean-edge noise caused all three Object 03 trials to fall below the 0.70 threshold. This suggests Candidate A's default displacement is too weak for this perturbation level on this object.

### Amplitude / distortion trade-off on Object 03

| Safety divisor | Peak displacement / mean edge | RMS displacement / mean edge | Median correlation at sigma 0.001 edge | False rejects |
|---:|---:|---:|---:|---:|
| 1000 | 0.0010 | 0.000368 | 0.338192 | 3/3 |
| 500 | 0.0020 | 0.000736 | 0.584987 | 3/3 |
| 250 | 0.0040 | 0.001473 | 0.821817 | 0/3 |
| 100 | 0.0100 | 0.003682 | 0.962753 | 0/3 |
| 50 | 0.0200 | 0.007363 | 0.989365 | 0/3 |

Higher amplitude improves this particular noise test but increases geometric displacement. No default was changed. The 3-trial sweep is exploratory and does not establish a safe or optimal distortion setting.

## Interpretation

Candidate A now shows promising aligned exact-mesh key discrimination on these three connected meshes, but its default-amplitude noise robustness is inadequate in this pilot. The amplitude sweep exposes a measurable robustness/distortion trade-off; choosing a larger amplitude requires a separate geometric-fidelity assessment and broader held-out testing. Do not lower the threshold or silently change the default.

This pilot did **not** test real-mesh rigid registration, general remeshing beyond linear subdivision, cropping, voxel reconstruction, fragmented meshes, adversarial watermark removal, independent physical specimens, provenance, ownership, or chain of custody. It does not establish archaeological authenticity or forensic/legal reliability.

## Reproducibility and implementation status

- Research branch: `research/topology-resilient-embedding`.
- Candidate A module: `research/topology_resilient/intrinsic_field.py`.
- CI regression suite: 34 tests passed on Python 3.10, 3.11, and 3.12 for the registration-test commit (`79287e1ca3df5f8e9055cbfab6fb446a6bcefbf6`). The existing synthetic benchmark job in that workflow is separate from Candidate A and completed successfully.
- The local pilot used the uploaded OBJ meshes and a standalone reproduction of Candidate A's field and exact triangle-projection calculations. It is not a committed repository benchmark runner. The local topology probes were exploratory and used a simple vertex-clustering decimator.
- Production defaults, the 0.70 threshold, main branch, and existing production audit path remain unchanged.
