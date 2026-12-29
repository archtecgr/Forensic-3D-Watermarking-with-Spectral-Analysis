# Amplitude-versus-noise follow-up — three real meshes (2026-12-29)

## Scope

Candidates A, B and C were tested on Objects 03, 05 and 10 at safety divisors 1000 (current prototype default) and 250. Each condition received three independent Gaussian-noise trials at sigma = 0.001 times mean edge length, plus exact-marked and Taubin-5 smoothing checks. The fixed 0.70 comparator was not changed. This remains a small exploratory pilot.

## Noise results

| Candidate | Safety divisor | Object 03 | Object 05 | Object 10 | Total MATCH |
|---|---:|---:|---:|---:|---:|
| A | 1000 | 0/3 | 0/3 | 0/3 | 0/9 |
| A | 250 | 3/3 | 3/3 | 0/3 | 6/9 |
| B | 1000 | 0/3 | 0/3 | 0/3 | 0/9 |
| B | 250 | 0/3 | 3/3 | 3/3 | 6/9 |
| C | 1000 | 0/3 full matches (3 inconclusive) | 0/3 full matches (3 inconclusive) | 0/3 full matches (3 inconclusive) | 0/9 |
| C | 250 | 3/3 | 0/3 full matches (3 inconclusive) | 0/3 full matches (3 inconclusive) | 3/9 |

Candidate C's INCONCLUSIVE outcomes at divisor 250 on Objects 05 and 10 had strong spectral scores but insufficient combined spectral/spatial evidence. At divisor 250, Candidate B's Object 03 median was 0.689, narrowly below 0.70; A's Object 10 median was 0.614. These differences show object dependence rather than a universal amplitude fix.

## Distortion and smoothing

| Candidate | Divisor | Median RMS / mean edge | Median peak / mean edge | Taubin-5 results |
|---|---:|---:|---:|---|
| A | 1000 | 0.000347 | 0.001 | 3/3 NO MATCH |
| A | 250 | 0.001389 | 0.004 | 3/3 NO MATCH |
| B | 1000 | 0.000285 | 0.001 | 3/3 NO MATCH |
| B | 250 | 0.001141 | 0.004 | 3/3 NO MATCH |
| C | 1000 | 0.000231 | 0.001 | 3/3 NO MATCH |
| C | 250 | 0.000926 | 0.004 | 3/3 NO MATCH |

At divisor 250, peak displacement is about 0.4% of mean edge length. Increasing amplitude improves some noise trials, but **does not preserve the watermark through five smoothing iterations** for any candidate.

## Interpretation

A stronger watermark is a partial remedy for this specific low-level noise condition, not a topology-resilience solution. The best amplitude depends on the object and method: A passed on Objects 03 and 05, B on 05 and 10, and C only produced full matches on Object 03. This is not sufficient evidence to select a new global default. A conservation/perceptual distortion budget and larger held-out sample are still missing.

No production defaults or thresholds were changed. These results do not establish archaeological authenticity, provenance, ownership, chain of custody or forensic/legal reliability.
