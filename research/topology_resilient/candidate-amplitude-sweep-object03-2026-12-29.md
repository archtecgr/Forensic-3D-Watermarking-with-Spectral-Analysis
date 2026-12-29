# Embedding-amplitude follow-up — Object 03 (2026-12-29)

## Scope

Research-only follow-up on connected Object 03. The watermark amplitude was varied using safety divisors 1000, 500 and 250. At each setting, exact marked detection, three independent Gaussian-noise trials at sigma = 0.001 mean-edge length, and Taubin smoothing (5 iterations) were tested. The decision comparator remained 0.70. This is one mesh and three noise realizations per amplitude, not a population-level robustness estimate.

## Results

| Candidate | Safety divisor | RMS / mean edge | Peak / mean edge | Noise trials passing | Median noise score | Taubin 5 |
|---|---:|---:|---:|---:|---:|---|
| A | 1000 | 0.000347 | 0.001 | 0/3 | 0.327 | NO MATCH |
| A | 500 | 0.000695 | 0.002 | 0/3 | 0.567 | NO MATCH |
| A | 250 | 0.001389 | 0.004 | 3/3 | 0.808 | NO MATCH |
| B | 1000 | 0.000239 | 0.001 | 0/3 | 0.229 | NO MATCH |
| B | 500 | 0.000478 | 0.002 | 0/3 | 0.427 | NO MATCH |
| B | 250 | 0.000956 | 0.004 | 0/3 | 0.689 | NO MATCH |
| C | 1000 | 0.000251 | 0.001 | 0/3 full matches (3 INCONCLUSIVE) | 0.247 combined | NO MATCH |
| C | 500 | 0.000503 | 0.002 | 0/3 full matches (3 INCONCLUSIVE) | 0.451 combined | NO MATCH |
| C | 250 | 0.001006 | 0.004 | 3/3 | 0.708 combined | NO MATCH |

Candidate C's spectral correlation at divisor 250 was approximately 0.999 in all three noise trials; the patch channel rose to approximately 0.50, allowing the combined score to cross 0.70. At divisors 1000 and 500, the spectral channel remained strong but the patch channel was insufficient, so the detector correctly returned INCONCLUSIVE.

## Interpretation

- Raising amplitude to divisor 250 improved mild-noise detection for A and C on this mesh. B approached but did not reach 0.70 (median 0.689).
- The improvement did not survive five Taubin smoothing iterations: all candidates and all amplitude settings returned NO MATCH.
- At divisor 250, peak displacement was 0.004 mean-edge lengths (0.4% of the mean edge length). This is a measurable distortion increase; no perceptual or conservation-safe bound has been established.
- No default amplitude or production setting was changed. A broader amplitude study on held-out meshes and geometric-fidelity measures is required before considering any change.

This does not establish archaeological authenticity, provenance, ownership, chain of custody or forensic/legal reliability.
