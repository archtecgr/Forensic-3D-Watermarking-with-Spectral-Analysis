# Geometric-fidelity assessment baseline — 2026-12-29

**Status:** research-only assessment; no acceptance limits approved  
**Branch:** `research/topology-resilient-embedding`  
**Candidates:** A (intrinsic field), B (local-patch signatures), C (hybrid spectral + spatial)

## Executive finding

The current prototypes have a measurable and controllable displacement scale, but the available experiments do **not** yet establish that any amplitude is geometrically or conservation-safe. The current benchmark runner records vertex displacement magnitude for same-indexed meshes. It does not yet report the full shape-fidelity measures already required by `protocol.yaml`: normal displacement, symmetric surface distance, relative area change, watertight volume change, normal deviation, and mesh validity.

Accordingly, this report establishes a reproducible **displacement baseline**, identifies the missing geometric evidence, and defines the next measurement protocol. It does not declare a safe amplitude or change any default.

## 1. Existing displacement evidence

The three-mesh amplitude follow-up tested Objects 03, 05 and 10. Each method used its default amplitude (safety divisor 1000) and a stronger exploratory amplitude (divisor 250). The reported values are medians across the three objects.

| Candidate | Safety divisor | RMS displacement / mean edge | Peak displacement / mean edge |
|---|---:|---:|---:|
| A | 1000 | 0.000347 | 0.001 |
| A | 250 | 0.001389 | 0.004 |
| B | 1000 | 0.000285 | 0.001 |
| B | 250 | 0.001141 | 0.004 |
| C | 1000 | 0.000231 | 0.001 |
| C | 250 | 0.000926 | 0.004 |

Interpretation:

- Divisor 250 produces approximately four times the peak displacement of divisor 1000.
- At divisor 250, the peak displacement is about 0.4% of the mean edge length. This is a scale-relative displacement statistic, **not** a perceptual, archaeological-conservation, or metrological tolerance.
- Candidate C has the lowest reported RMS displacement in this small sample at both amplitudes. That alone does not establish superior surface fidelity: area, volume, normal, and surface-distance changes have not been compared.
- These are medians from three uploaded meshes, not a population estimate. The uploads have not been established as independent physical specimens.

The per-object amplitude/noise results also show that divisor 250 improved some low-level noise trials but not all method/object combinations. All three candidates still failed the Taubin-5 smoothing checks at both tested amplitudes. The amplitude change is therefore a limited noise-versus-distortion trade-off, not a robustness solution.

## 2. What the current number does and does not measure

The current `_distortion` helper in `benchmarks/run_research_candidates.py` computes:

- RMS Euclidean displacement between corresponding vertices;
- maximum Euclidean displacement;
- both values normalized by the reference mesh's mean edge length.

This is useful for same-topology embedding comparisons. It is not a complete geometric-fidelity assessment:

1. It measures Euclidean displacement, not signed displacement along the original surface normal.
2. It assumes corresponding vertex indices and returns missing values when vertex-array shapes differ.
3. It does not measure the distance between the two triangle surfaces.
4. It does not quantify surface-area or enclosed-volume changes.
5. It does not quantify face-normal deviation or local mesh validity.
6. It cannot by itself determine whether the change is acceptable for a particular archaeological, metrological, or conservation workflow.

A low vertex displacement can coexist with local changes in normals or thin structures; conversely, a correspondence-free surface distance can hide a localized peak. Multiple complementary metrics are required.

## 3. Geometric-fidelity measurement protocol

The next benchmark revision should record the following metrics for each source object, candidate, amplitude, and stochastic trial:

| Metric | Definition / reporting |
|---|---|
| RMS normal displacement | RMS of signed vertex displacement projected onto reference vertex normals; also report normalized by mean edge length |
| Maximum absolute normal displacement | Maximum absolute signed normal displacement; normalized by mean edge length |
| Symmetric Chamfer distance | Area-aware sampled surface-to-surface distance in both directions; report RMS and 95th percentile, normalized by mean edge length |
| Relative surface-area change | `(marked_area - reference_area) / reference_area` |
| Relative volume change | Same relative difference only when both meshes are watertight and consistently oriented; otherwise explicitly unavailable |
| Normal deviation | Area-weighted distribution of corresponding or sampled surface-normal angular differences; report median and 95th percentile |
| Mesh validity | Watertightness, winding consistency, degenerate faces, unreferenced vertices, and component count before and after |
| Displacement distribution | RMS, median, 95th percentile, and maximum; retain existing vertex-displacement values for continuity |

Implementation requirements:

- Preserve the original and marked mesh without implicit repair before measuring; report any cleanup separately.
- Use deterministic, area-aware surface sampling with a recorded seed and sample count for surface-distance metrics.
- For same-topology embedding, retain vertex correspondence metrics and add normal-projected displacement.
- For topology-changing comparisons, use bidirectional surface distances rather than pretending vertex indices correspond.
- Record every metric per object and per trial; do not collapse all meshes into one pooled average.
- Keep geometric-fidelity metrics separate from watermark-detection verdicts.
- Report undefined volume values for open/non-watertight meshes rather than closing them silently.
- Add unit tests for identical meshes, known rigid transforms, a known normal offset, area scaling, watertight volume scaling, and changed-topology surface comparisons.

## 4. Acceptance limits: deliberately not set yet

No universal safe threshold is defensible from the current three-mesh pilot. A limit must be chosen against the intended use and measurement uncertainty, not selected merely because the prototype can meet it.

Before selecting an amplitude, the project must:

1. Define the intended object classes and downstream use (research visualization, measurement, conservation record, or forensic comparison).
2. Obtain a baseline for scan repeatability and instrument uncertainty on representative physical specimens.
3. Agree on per-metric tolerances with the relevant domain expert or conservation/metrology workflow.
4. Predeclare the limits before the held-out amplitude comparison.
5. Evaluate the watermark's detection performance and false-reject behavior at every amplitude that passes the geometry gate.

Until those steps are complete, divisors 1000 and 250 remain experimental settings only. Do not change the default, relax the 0.70 exploratory comparator, or promote a candidate based on this report.

## 5. Decision and next task

**Decision:** retain the current defaults and production isolation. The available evidence supports a displacement-scale comparison, but not a claim that Candidate A, B, or C is geometrically safe.

**Next implementation task:** extend the research benchmark with the complementary geometry metrics above, beginning with same-topology embedding cases and then adding correspondence-free surface metrics. Add deterministic unit tests before rerunning the three-object amplitude comparison. Only after the metric pipeline is verified should we ask for or define domain-specific acceptance limits.

## Source records

- `benchmarks/candidate-benchmark-real-mesh-2026-12-29.md`
- `research/topology_resilient/candidate-amplitude-sweep-3-meshes-2026-12-29.md`
- `research/topology_resilient/protocol.yaml`

This is a research assessment, not evidence of archaeological authenticity, provenance, ownership, chain of custody, conservation safety, or legal admissibility.
