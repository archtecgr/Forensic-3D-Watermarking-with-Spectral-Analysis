# Optimized consistent-mass milestone — 28 December 2026

## Scope and implementation

The experimental consistent-FEM-mass path has been optimized and integrated behind an explicit Python API option:

```python
marked_vertices, metadata = embed_watermark(
    vertices, faces, secret_key,
    num_coefficients=10,
    mass_scheme="consistent",
)
```

The desktop GUI and default Python API remain on the existing lumped-mass method. No automatic migration or default switch was made.

The new solver:
- assembles the cotangent stiffness matrix vectorially;
- assembles the linear-triangle consistent FEM mass matrix sparsely;
- groups component vertices/faces once, avoiding repeated full-mesh scans;
- uses a two-pass component strategy, solving full spectra only for components that can contribute to the global lowest modes;
- uses a single-component sparse eigensolve fast path;
- stores only the mass-projected basis `M @ U`, not the full mass matrix.

The basis satisfies `U.T @ M @ U ≈ I`. The compact projected basis is sufficient for extraction.

## Keyfile compatibility

- Existing authenticated **v2** keyfiles remain readable and were tested through the full audit path.
- New default lumped-mass embeddings continue to create v2 files.
- Consistent-mass embeddings create authenticated **v3** keyfiles. The v3 encrypted payload contains `M @ U`.
- Legacy v1 keyfiles remain rejected.

A previously generated v2 Object 06 keyfile was loaded with the new reader and still returned `WATERMARK MATCH` (correlation 0.9999848).

## Full real-mesh end-to-end results

The complete `run_audit` path was exercised on all 11 uploaded OBJ meshes at the unchanged correlation threshold of 0.70.

| Control group | Trials | Accepted | Rejected |
|---|---:|---:|---:|
| Exact marked meshes | 11 | 11 | 0 |
| Rigid transform + uniform scale | 11 | 11 | 0 |
| Unmarked source meshes | 11 | 0 | 11 |
| Wrong-payload keyfiles | 11 | 0 | 11 |
| 0.5× noise positive trials | 30 | 30 | 0 |
| 1× noise positive trials | 30 | 30 | 0 |
| **Positive total** | **82** | **82** | **0** |
| **Negative total** | **22** | **0** | **22** |
| 2× noise stress (Object 06) | 20 | 19 | 1 |

The Object 06 0.5× and 1× noise groups include 20 full-audit trials each. For the other ten meshes, one trial per amplitude was run. The positive total also includes the exact and rigid-transform controls.

The highest wrong-key correlation among the 11 meshes was 0.6160, below the unchanged 0.70 threshold by 0.084. This is the closest observed negative control and should remain under observation.

### Paired Object 06 noise comparison

The new consistent-mass path was tested using the **same 20 RNG seeds and noise amplitudes** as the earlier lumped-mass full-audit experiment.

| Noise amplitude | Lumped false rejects | Consistent false rejects | Lumped median correlation | Consistent median correlation |
|---:|---:|---:|---:|---:|
| 0.5× | 3/20 | **0/20** | 0.9538 | **0.9938** |
| 1× | 5/20 | **0/20** | 0.8606 | **0.9723** |
| 2× stress | 9/20 | **1/20** | 0.7212 | **0.9045** |

At 2× noise, the one consistent-mass rejection had correlation 0.6547. The 2× level is a stress test, not a normal operating guarantee.

The 0/20 and 1/20 observed error counts have wide uncertainty intervals: the 95% Wilson upper bound is about 16.1% for 0/20 and the 1/20 interval is about 0.9%–23.6%. These small repeated trials demonstrate improvement on this one geometry, not a general population error rate.

Across all 22 negative controls there were no false accepts; the 95% Wilson upper bound for 0/22 is still about 14.9%. The 11 uploaded files have not been independently verified as 11 distinct physical artefacts, so these controls cannot establish a low false-accept rate.

## Runtime

The optimized consistent-mass basis computation completed for all 11 supplied meshes. Measured embedding/spectral times ranged from approximately 0.6 to 8.6 seconds per mesh in this runtime. Objects 06–08 and 11, which contain hundreds of connected components, no longer exhibit the earlier multi-minute Object 08 timeout.

A unit-level end-to-end test and one real-mesh full-audit test passed with randomly permuted vertex order using the consistent-mass keyfile path. The real-mesh Object 03 probe (19,307 vertices) returned WATERMARK MATCH at correlation 0.99908, ICP residual 5.80e-6, p95 correspondence distance 2.22e-5, and 100% unique coverage in 17.1 seconds. Larger fragmented-mesh ICP permutation tests with the consistent-mass path are still outstanding.

## Validation and limitations

- Local test suite: **18 passed**.
- Full audit: 82/82 positive trials accepted; 0/22 negative controls accepted.
- Object 06 paired noise: 0/20 rejects at 0.5×, 0/20 at 1×, 1/20 at 2× stress.
- Threshold remains 0.70; no tuning was performed.
- No changes were made to the GUI default or `main`.

These results are engineering evidence on supplied meshes, not archaeological provenance validation, proof of ownership, or courtroom validation. The meshes lack verified acquisition/collection metadata and independent physical-object identity. Remeshing, decimation, smoothing, cropping, partial overlap, scanner-specific noise, and large real-mesh ICP tests remain necessary.

## Decision

The consistent-mass path is now integrated as an opt-in experimental method with v3 keyfiles and v2 backward compatibility. The Object 06 noise improvement is substantial and seed-matched, while the solver runtime is now practical on the fragmented supplied meshes.

**Do not switch the application default or merge on this evidence alone.** Keep the path opt-in until independent datasets, topology-changing attacks, and broader negative controls have been tested.
