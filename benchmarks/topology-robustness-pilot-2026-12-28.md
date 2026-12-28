# Topology-change robustness pilot — 2026-12-28

## Protocol

- Acceptance threshold frozen at **0.70** for every audit; no threshold tuning.
- All new embeddings used the opt-in consistent FEM mass path and authenticated **v3** keyfiles.
- Candidates were evaluated through the public full-audit path.
- The 11 supplied OBJ files are not verified as 11 independent physical archaeological objects. This is an engineering pilot only.

## Results

Object 03 (19,307 vertices; 38,638 faces) was used for the topology and surface-processing probes.

| Transformation | Candidate / parameter | Verdict | Correlation | Interpretation |
|---|---|---:|---:|---|
| Exact marked baseline | 19,307 vertices | MATCH | 0.9950 | Baseline control |
| Vertex-cluster decimation | ~32.5% fewer vertices (19,307 → 13,036) | NO MATCH | -0.1649 | Registration passed; payload not recovered |
| Vertex-cluster decimation | ~55.6% fewer vertices (19,307 → 8,563) | NO MATCH | -0.1868 | Registration passed; payload not recovered |
| Linear subdivision | 4× triangle subdivision | INCONCLUSIVE | — | Surface correspondence quality gate failed |
| Voxel reconstruction | pitch ≈ 3.50 model units | INCONCLUSIVE | — | ICP error ≈ 0.0215; correspondence gate failed |
| Taubin smoothing | 5 iterations | NO MATCH | 0.3066 | Signal degraded below threshold |
| Taubin smoothing | 20 iterations | NO MATCH | -0.1061 | Stronger smoothing further degraded signal |
| Plane crop | one half-space retained | INCONCLUSIVE | — | ICP shape error ≈ 0.1299, above the 0.035 shape gate |

A 70% target-reduction decimation case was not completed and remains outstanding. The current nearest-vertex transfer path does not support a robustness claim for decimation, subdivision, or remeshing.

## Scanner-like measurement variation

Independent Gaussian noise was added to Object 03 and expressed as a fraction of mean unique-edge length. Each row is one seeded trial, not a repeated-trial error estimate.

| σ / mean edge length | Verdict | Correlation |
|---:|---:|---:|
| 0.000001 | MATCH | 0.99673 |
| 0.000003 | MATCH | 0.99673 |
| 0.000010 | MATCH | 0.99674 |
| 0.000020 | MATCH | 0.99674 |
| 0.000050 | MATCH | 0.99675 |
| 0.000100 | NO MATCH | 0.21715 |
| 0.000500 | NO MATCH | 0.21998 |
| 0.001000 | NO MATCH | 0.25764 |

The transition is specific to this mesh, watermark amplitude, and seeded trials; it is not a scanner tolerance specification. Higher-amplitude exploratory probes (0.02×, 0.05×, and 0.10× mean edge length) also failed.

## Larger fragmented-mesh ICP with v3 keyfiles

These full-audit vertex-order permutation probes preserve topology and geometry; they are not remeshing tests.

| Object | Vertices | Faces | Verdict | Correlation | ICP error | p95 distance | Unique coverage | Time |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 07 | 68,810 | 121,194 | MATCH | 0.999529 | 1.27e-8 | 1.58e-6 | 88.07% | 5.12 s |
| 08 | 72,962 | 125,929 | MATCH | 0.999493 | 1.57e-8 | 3.02e-6 | 86.33% | 7.10 s |
| 11 | 71,452 | 120,928 | MATCH | 0.999654 | 4.81e-9 | 1.45e-6 | 84.62% | 5.00 s |

## Interpretation and next work

1. The v3 path passes large fragmented-mesh ICP vertex-permutation checks.
2. It does not yet demonstrate robustness to decimation or smoothing; subdivision and voxel reconstruction were inconclusive because correspondence failed.
3. Cropping/partial overlap is unsupported by current global registration and correspondence gates.
4. Scanner-noise tolerance is narrow relative to watermark displacement in this pilot.
5. No threshold change, default switch, or forensic reliability claim is justified.

Next: implement closest-point-on-triangle surface correspondence with confidence and bidirectional coverage checks; topology-aware transfer of the stored displacement field; explicit partial-overlap registration; repeated scanner-noise trials across held-out objects and seeds; and complete the 70% decimation case. Keep threshold 0.70 frozen and consistent-mass embedding opt-in.

These results do not authenticate archaeological provenance, physical-object identity, ownership, or chain of custody.
