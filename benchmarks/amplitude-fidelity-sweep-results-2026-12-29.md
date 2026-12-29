# Real-Mesh Amplitude and Geometric-Fidelity Sweep

**Date:** 2026-12-29  
**Repository branch:** `research/topology-resilient-embedding`  
**Repository commit tested:** `9303b2ffab5152ad05ad1c04e4068697481211e9`  
**Scope:** Candidates A, B and C; safety divisors 1000 and 250; Objects 03, 05 and 10.

## Executive result

The six-run experiment completed successfully: **1,260 result rows**, six subprocess runs, three meshes per run, zero failed objects and zero runner errors.

All three candidates detected all three exact marked inputs at both amplitudes (18/18 exact-marked cases overall). However, increasing watermark strength from divisor 1000 to 250 did **not** make the detector reliably survive the tested scanner-like Gaussian noise at the frozen 0.70 threshold:

- Candidates A and B: **0/60 MATCH** at each noise level and amplitude.
- Candidate C: **0/60 MATCH** at each noise level and amplitude; most cases were `INCONCLUSIVE` because its spectral channel remained strong while its patch channel weakened.
- All candidates failed the tested Taubin smoothing and vertex-cluster decimation cases as positive detections.
- A and B retained detection after linear subdivision on all three meshes; C returned `INCONCLUSIVE` because its detector does not support changed indexed topology.

**Decision:** do not change the default amplitude and do not claim topology or scanner-noise resilience from this experiment. Divisor 250 produces approximately four times the peak vertex displacement, but did not yield a successful 0.70-threshold detection in the expanded 20-repeat noise panel.

## Experimental configuration

| Setting | Value |
|---|---|
| Input meshes | Objects 03, 05 and 10 |
| Mesh sizes | 19,307 / 19,683 / 19,377 vertices |
| Candidates | A, B and C |
| Safety divisors | 1000 and 250 |
| Noise repeats | 20 per mesh, per sigma |
| Noise levels | 0.001, 0.002 and 0.005 × mean edge length |
| Random seed | 20261229 |
| Detection threshold | 0.70 (exploratory comparator; not calibrated for B or C) |
| Geometry sampling | 4,000 deterministic area-weighted surface samples per fidelity comparison |
| Total | 6 runs × 210 rows = 1,260 rows |

Each candidate/divisor pair ran in its own fresh Python subprocess. All six subprocesses returned exit code 0, each completed all three objects, and each reported zero failed objects.

## Detection results

Each sigma has 60 trials per candidate/divisor (3 objects × 20 repeats).

| Divisor | Candidate | Sigma 0.001 | Sigma 0.002 | Sigma 0.005 |
|---:|:---:|:---:|:---:|:---:|
| 1000 | A | 0/60 MATCH | 0/60 MATCH | 0/60 MATCH |
| 1000 | B | 0/60 MATCH | 0/60 MATCH | 0/60 MATCH |
| 1000 | C | 0/60 MATCH; 60 inconclusive | 0/60 MATCH; 60 inconclusive | 0/60 MATCH; 31 no-match, 29 inconclusive |
| 250 | A | 0/60 MATCH | 0/60 MATCH | 0/60 MATCH |
| 250 | B | 0/60 MATCH | 0/60 MATCH | 0/60 MATCH |
| 250 | C | 0/60 MATCH; 60 inconclusive | 0/60 MATCH; 60 inconclusive | 0/60 MATCH; 60 inconclusive |

Median detector correlations for each noise level:

| Divisor | Candidate | 0.001 | 0.002 | 0.005 |
|---:|:---:|---:|---:|---:|
| 1000 | A | 0.116 | 0.056 | 0.022 |
| 1000 | B | 0.170 | 0.089 | 0.037 |
| 1000 | C (combined) | 0.173 | 0.086 | 0.035 |
| 250 | A | 0.436 | 0.231 | 0.090 |
| 250 | B | 0.543 | 0.317 | 0.140 |
| 250 | C (combined) | 0.574 | 0.331 | 0.139 |

The stronger setting improved median correlations, but none crossed the 0.70 comparator in the expanded panel. For Candidate C, the median spectral correlations at divisor 250 were 0.999, 0.996 and 0.973 across the three noise levels, while median patch correlations were only 0.407, 0.234 and 0.099. The combined conservative detector therefore remained inconclusive; a strong spectral sub-score alone is not a full detector match.

## Exact-marked embedding fidelity

The following values are medians across the three exact-marked meshes. Distances and displacement are normalized by the source mesh's mean edge length.

| Divisor | Candidate | RMS displacement | Peak displacement | Symmetric surface-distance p95 | Reference → candidate p95 | Candidate → reference p95 | Surface-area relative change |
|---:|:---:|---:|---:|---:|---:|---:|---:|
| 1000 | A | 0.000124 | 0.001000 | 0.000248 | 0.000250 | 0.000247 | -2.73e-7 |
| 1000 | B | 0.000160 | 0.001000 | 0.000314 | 0.000311 | 0.000318 | -8.89e-8 |
| 1000 | C | 0.000179 | 0.001000 | 0.000330 | 0.000330 | 0.000332 | -3.36e-6 |
| 250 | A | 0.000497 | 0.004000 | 0.000990 | 0.001002 | 0.000983 | -1.08e-6 |
| 250 | B | 0.000640 | 0.004000 | 0.001254 | 0.001243 | 0.001269 | -3.50e-7 |
| 250 | C | 0.000716 | 0.004000 | 0.001324 | 0.001321 | 0.001332 | -1.34e-5 |

The directional surface-distance columns are both reported because one-sided coverage loss can be hidden by a single direction. These are deterministic sampled surface-distance estimates, **not exact continuous Hausdorff distances**. Surface-area relative changes are small in these exact embedding cases; this does not establish perceptual or conservation safety.

## Topology and transformation outcomes

Across the three meshes, at both divisors:

- **Linear subdivision:** A = 3/3 MATCH; B = 3/3 MATCH; C = 3/3 INCONCLUSIVE (changed indexed topology unsupported by its detector).
- **Taubin smoothing, 5 iterations:** A and B = 0/3 MATCH; C = 0/3 MATCH.
- **Taubin smoothing, 20 iterations:** A and B = 0/3 MATCH; C = 0/3 MATCH.
- **Vertex-cluster decimation at 25%, 50% and 70% reduction:** A and B = 0/3 MATCH at every reduction; C = 3/3 INCONCLUSIVE at every reduction.
- **Rigid uniform-scale probe:** A = one NO MATCH and two INCONCLUSIVE; B and C = 3/3 INCONCLUSIVE.

The decimator is deterministic vertex clustering, not quadric-error decimation. These results do not cover remeshing, voxel reconstruction, cropping, adversarial editing or independently calibrated scanner pipelines.

## Negative controls and execution integrity

For every candidate/divisor combination:

- Exact marked inputs: 3/3 MATCH.
- Unmarked originals: 0/3 MATCH (all NO MATCH).
- Wrong-key controls: 0/3 MATCH (all NO MATCH).
- Runner errors: zero.
- Failed objects: zero.

These are finite controls on three meshes, not a calibrated false-accept probability or cryptographic-security proof.

## Interpretation and next steps

1. **Keep the default amplitude unchanged.** Divisor 250 increases peak displacement from 0.1% to 0.4% of mean edge length and increases embedding RMS, but still produces no successful noise detections in the 60-trial-per-sigma panel.
2. **Do not label any candidate scanner-noise robust.** The current threshold and embedding/detection combination are not validated for this noise range.
3. **Treat Candidate C's inconclusive verdicts separately from no-match.** Its spectral channel can remain high while the patch channel collapses; the conservative combined decision correctly avoids declaring a match.
4. **Prioritize topology-resilient signal design.** Smoothing and decimation remain failure points for A and B, while C currently lacks a positive topology-changed detection path.
5. **Reconcile the earlier small pilot.** The previous three-trial amplitude pilot appeared to show some A/B matches at divisor 250. This expanded 20-repeat configuration did not reproduce that result (0/60 at sigma 0.001 for A and B). Different random draws and the larger sample mean that the earlier small result should remain provisional until the exact configurations are compared.

## Reproducibility artifacts

The accompanying ZIP contains:
- Combined `amplitude-fidelity-sweep.json` and `.csv`.
- All six per-run `candidate-benchmark.json` and `.csv` files.
- Per-run stdout/stderr logs.

The JSON records the full 1,260-row dataset, the fixed seed, threshold, per-run metadata and summary statistics.
