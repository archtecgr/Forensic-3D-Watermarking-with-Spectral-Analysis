# Unified real-mesh benchmark — Candidates A, B and C

**Date:** 2026-12-29  
**Research branch:** `research/topology-resilient-embedding`  
**Comparator:** 0.70 (frozen; exploratory for B/C)  
**CI:** 48 tests passed on Python 3.10, 3.11 and 3.12; existing synthetic benchmark passed.

## Scope

The unified runner evaluated the three research candidates against 11 uploaded OBJ meshes. It produced 291 rows covering exact marked controls, unmarked controls, wrong-key controls, rigid-pose probes, subdivision, decimation, smoothing and scanner-like Gaussian noise.

Seven meshes are single-component (Objects 01–05, 09 and 10). Objects 06–08 and 11 are fragmented/open-boundary. The 11 uploads are not verified as 11 independent physical archaeological artefacts.

## Exact and negative controls

| Candidate | Exact marked | Negative controls | False accepts |
|---|---:|---:|---:|
| A | 7/7 | 14 | 0 |
| B | 7/7 | 14 | 0 |
| C | 3/3 | 6 | 0 |

A and B matched exact marked meshes on all seven connected inputs for which their connected-mesh embedding succeeded. C matched all three connected meshes within its 25,000-vertex compute cap. No unmarked or wrong-key control was accepted in this finite pilot; this is not a general false-accept-rate estimate.

| Candidate | Unmarked max score | Wrong-key max raw score | Wrong-key controls |
|---|---:|---:|---:|
| A | 0.000 | 0.361 | 7 |
| B | 0.000 | 0.203 | 7 |
| C | 0.000 | 0.286 | 3 |

## Transformation results

### Linear subdivision

- Candidate A: 3/3 MATCH on Objects 03, 05 and 10 (correlations approximately 0.99976–0.99989).
- Candidate B: 3/3 MATCH on the same objects (approximately 0.99913–0.99977).
- Candidate C: 3/3 INCONCLUSIVE because its detector requires unchanged indexed topology. This is unsupported, not a negative signal result.

### Decimation and smoothing

- A and B returned NO MATCH for all nine tested vertex-cluster decimation cases (three reduction levels on three objects).
- All three candidates returned NO MATCH for the six Taubin smoothing cases (5 and 20 iterations on three objects).
- C's topology-changing decimation results are INCONCLUSIVE because changed topology is not supported by its detector.

### Scanner-like noise

Three independent trials were run at each of sigma = 0.001, 0.002 and 0.005 times mean edge length on Objects 03, 05 and 10 (nine observations per level per candidate).

| Candidate | Sigma | Verdicts | Median score |
|---|---:|---|---:|
| A | 0.001 | 9 NO MATCH | 0.116 |
| A | 0.002 | 9 NO MATCH | 0.057 |
| A | 0.005 | 9 NO MATCH | 0.026 |
| B | 0.001 | 9 NO MATCH | 0.163 |
| B | 0.002 | 9 NO MATCH | 0.090 |
| B | 0.005 | 9 NO MATCH | 0.038 |
| C | 0.001 | 9 INCONCLUSIVE | 0.172 combined |
| C | 0.002 | 9 INCONCLUSIVE | 0.089 combined |
| C | 0.005 | 6 INCONCLUSIVE, 3 NO MATCH | 0.038 combined |

C's spectral channel remained strong at the two lower noise levels (median correlations 0.979 and 0.938), while its patch channel collapsed (medians 0.122 and 0.063). The combined detector therefore returned INCONCLUSIVE rather than claiming a complete match.

## Rigid registration

Candidate A's Object 03 registration reached residual **3.14e-06** and recovered the expected uniform-scale ratio (**0.740740**, versus 1/1.35). However, keyed-field correlation was only **0.417**, below 0.70. Geometric registration succeeded while signal verification failed. Candidate B and C do not yet implement rigid registration.

## Distortion and runtime

| Candidate | Median RMS / mean edge | Median peak / mean edge | Median embed time | Median exact detection time | Median process peak RSS |
|---|---:|---:|---:|---:|---:|
| A | 0.000161 | 0.001000 | 0.73s | 1.02s | 209.8 MiB |
| B | 0.000195 | 0.001000 | 0.89s | 1.22s | 219.2 MiB |
| C | 0.000179 | 0.001000 | 3.07s | 0.23s | 222.0 MiB |

RSS is process-wide high-water memory, not a per-case allocation measurement.

## Compute limits and exclusions

- A/B require connected meshes; Objects 06–08 and 11 return INCONCLUSIVE at embedding setup.
- Transformed-mesh scoring is restricted to source meshes at or below 25,000 vertices. Larger connected objects retain exact and negative controls but transformed cases are INCONCLUSIVE.
- C's sparse spectral embedding is capped at 25,000 vertices; it was evaluated only on Objects 03, 05 and 10.
- Decimation is deterministic vertex clustering, not quadric-error decimation.
- Cropping, voxel reconstruction, adversarial removal, calibrated scanner noise and independent physical specimens were not included.

## Conclusion

Candidate A is the strongest current baseline for exact matching and subdivision transfer. Candidate B also transfers through subdivision and has lower finite wrong-key scores in this sample. Candidate C provides useful separate spectral/spatial diagnostics, but its patch channel is fragile under noise and its detector is topology-limited. None is robust to the tested decimation or smoothing, and none is ready for production or forensic claims.

Keep the production branch, defaults and 0.70 threshold unchanged. This work remains isolated on the research branch; nothing was merged. The results do not establish archaeological authenticity, provenance, ownership, chain of custody or legal admissibility.
