# Topology-Resilient Embedding Research v2

**Status:** Research design; no production algorithm changes  
**Baseline:** `fix/comprehensive-forensic-audit`  
**Research branch:** `research/topology-resilient-embedding`  
**Detection threshold:** 0.70 (frozen for comparative experiments)  
**Default production path:** Vertex correspondence + lumped mass (unchanged)  
**Experimental mass path:** Consistent mass remains opt-in

## 1. Research question

Can a keyed geometric watermark be embedded and recovered when the candidate mesh has undergone topology-changing operations—especially decimation, remeshing, smoothing, partial reconstruction, or voxel reconstruction—without lowering the existing detection threshold or introducing unacceptable geometric distortion?

The current system is a useful baseline, but the pilot shows a signal-transfer limitation: some reconstructed candidates register geometrically and have high surface overlap while their extracted watermark correlation remains low. This research therefore focuses on the representation and transfer of the watermark signal, not only on registration.

## 2. Evidence motivating the work

The current engineering pilot found:

- Linear subdivision passed on Object 03 using the opt-in surface path (correlation 0.884115).
- Decimation at approximately 25%, 50%, and 70% target reductions failed at the frozen threshold.
- Taubin smoothing at 5 and 20 iterations failed.
- Voxel/marching-cubes reconstructions on Objects 03 and 05 failed despite generally strong registration and bidirectional overlap.
- A 90%-retained crop registered with high overlap but failed signal recovery; more aggressive crops were often inconclusive.
- The surface path's large-mesh 16-centroid query is explicitly approximate, even though it matched exact queries on the finite 10,000-point comparison sample.

These results are limited to the tested meshes, keys, processing parameters, and implementations. They are not population-level performance estimates.

## 3. Design principles

1. **Separate embedding from detection.** A detector must not be tuned to make a particular benchmark pass.
2. **Preserve the baseline.** All candidate methods live in separate modules and are opt-in. Do not modify the default GUI/API path during research.
3. **Freeze the comparator.** Use the same 0.70 threshold for the first comparative phase. Do not optimize the threshold on the test set.
4. **Measure distortion.** Every embedding method must report geometric displacement and surface change alongside detection performance.
5. **Use object-level data splits.** Transformed copies of one source object must never be split across development and held-out sets.
6. **Keep registration and signal recovery separate.** Report registration failure as INCONCLUSIVE where appropriate; do not convert it into a watermark non-match.
7. **Use independent negative controls.** Wrong keys, unmarked meshes, unrelated meshes, and deliberate signal-removal attempts are distinct controls.
8. **Do not infer provenance.** A successful watermark match is evidence of keyed-signal consistency, not proof of archaeological authenticity, ownership, or chain of custody.

## 4. Candidate architectures

The first research iteration will compare three families. These are hypotheses to test, not claims of established robustness.

### Candidate A — Multi-scale intrinsic surface field

Represent the payload as a smooth, keyed scalar displacement field over intrinsic surface neighbourhoods at several spatial scales. Construct the field using geodesic or heat-diffusion neighbourhoods rather than relying on a fixed vertex ordering.

Potential advantages:
- The representation is defined over the surface, not over a particular vertex list.
- Multi-scale support may retain some signal after moderate resampling.
- Local support may avoid dependence on one global eigenspace.

Main risks:
- Intrinsic neighbourhood correspondence can become unstable near boundaries, thin structures, and fragmented components.
- Smoothing and reconstruction may erase high-frequency components.
- Stable patch identification across partial overlap remains difficult.

### Candidate B — Local patch signatures with keyed modulation

Partition the surface into overlapping local patches using intrinsic descriptors and geometric context. Embed a keyed modulation in patch-level measurements such as integrated normal displacement, area-weighted shape statistics, or local spectral summaries.

Potential advantages:
- Patch measurements can be aggregated across different tessellations.
- Redundant overlapping patches may tolerate missing regions.
- Local matching may support partial overlap better than a single global basis.

Main risks:
- Patch identity and orientation may be ambiguous on symmetric objects.
- Decimation can remove small patches or change their boundaries.
- Patch aggregation may increase false matches unless negative controls are strong.

### Candidate C — Hybrid spectral and spatial watermark

Retain a low-amplitude global spectral component for broad shape support, but add a spatially distributed local component designed to survive resampling. Derive both from the same keyed payload with domain separation so the detector can test them independently and jointly.

Potential advantages:
- Combines global and local evidence.
- Enables ablation tests to identify which component contributes robustness.
- May provide graceful degradation when one signal family is damaged.

Main risks:
- Greater implementation and calibration complexity.
- Correlated evidence must not be incorrectly treated as independent.
- Added signal energy may increase geometric distortion.

## 5. Experimental sequence

### Stage 0 — Baseline lock and reproducibility

- Record the exact baseline commit and dependency versions.
- Preserve the current benchmark outputs and source meshes.
- Confirm deterministic embedding hashes for representative symmetric and irregular meshes.
- Add a research-only benchmark manifest with source hashes, key identifiers (never secrets), parameters, and random seeds.
- Do not modify the production API, GUI, keyfile format, or threshold.

**Exit condition:** A clean rerun reproduces the baseline measurements within documented deterministic or numerical tolerances.

### Stage 1 — Implement isolated prototypes

Create independent research modules, one per candidate architecture. Each module must expose a consistent interface:

- `embed(mesh, payload, key, config) -> marked_mesh, embedding_metadata`
- `detect(candidate_mesh, keyfile, config) -> structured_result`

The structured result should include:
- verdict: MATCH / NO MATCH / INCONCLUSIVE;
- correlation or method-specific score;
- registration residual and coverage, where applicable;
- approximate-search flags;
- distortion metrics;
- runtime and peak-memory measurements;
- explicit failure reason.

Do not reuse the production verdict logic in a way that hides method-specific uncertainty. Keep the 0.70 comparator only where the score is demonstrably on the same calibrated scale; otherwise report the score and mark the threshold comparison as not directly comparable.

### Stage 2 — Controlled transformation ladder

Apply the same deterministic transformations to each marked source and its unmarked control:

1. Vertex reordering and rigid/uniform-scale transforms.
2. Linear subdivision and isotropic remeshing.
3. Decimation at 25%, 50%, and 70% target reductions.
4. Mild and moderate Taubin/Laplacian smoothing.
5. Voxel and screened-Poisson-style reconstruction where tooling permits.
6. Partial crops with measured retained surface area and overlap.
7. Scanner-like noise at several normalized amplitudes.

For stochastic transformations, use multiple fixed, published seeds per object and report each trial. Keep separate results for each transformation family and severity.

### Stage 3 — Distortion and utility evaluation

For each embedding, report at minimum:

- maximum and RMS normal displacement;
- mean and percentile surface distance;
- symmetric Chamfer distance;
- relative surface-area change;
- volume change where the source is watertight;
- normal deviation;
- self-intersection or mesh-validity changes where measurable.

Do not use one scalar distortion metric as a substitute for the full set. Define acceptable distortion limits with domain experts before choosing a winning method.

### Stage 4 — Development and held-out evaluation

- Split by source object, not by transformed mesh.
- Use development objects for design iteration.
- Freeze method parameters and any thresholds before held-out evaluation.
- Include independent negative objects and wrong-key controls.
- Report ROC and DET curves, false-accept and false-reject rates, confidence intervals, and per-object/per-transformation breakdowns.
- Treat repeated perturbations of one object as repeated trials, not independent specimens.

### Stage 5 — Adversarial evaluation

After a candidate performs well on non-adversarial processing, test:
- targeted smoothing and denoising;
- signal attenuation and local displacement removal;
- cropping and patch replacement;
- remeshing designed to disrupt local correspondence;
- wrong-key and forged-keyfile controls;
- attempts to copy a watermark signal between unrelated geometries.

This stage must distinguish accidental processing robustness from resistance to deliberate removal or forgery.

## 6. Proposed repository layout

Keep research code separate from production modules:

```text
research/
  topology_resilient/
    README.md
    common.py
    intrinsic_field.py
    patch_signatures.py
    hybrid_watermark.py
    metrics.py
    protocol.yaml
benchmarks/
  topology_resilient/
    run_comparison.py
    manifests/
    reports/
tests/
  research/
    test_intrinsic_field.py
    test_patch_signatures.py
    test_hybrid_watermark.py
```

The first implementation should avoid changing `spectral_engine.py`, `forensic_audit.py`, `dna_keyfile.py`, or the GUI. If a candidate requires new persistent metadata, prototype it in a research-only sidecar before considering any keyfile schema change.

## 7. Initial acceptance gates

These are proposed research gates, not established forensic standards:

- Exact and rigid-transformed marked meshes must be detected reliably.
- Unmarked and wrong-key controls must not be accepted.
- The candidate must demonstrate repeatability across independent runs.
- Moderate topology changes must improve over the current surface-path baseline on held-out objects, not just the development mesh.
- Distortion must remain within limits agreed before results are examined.
- Any method-specific score must be calibrated on development data before a threshold is frozen.
- Inconclusive registration cases must remain separate from NO MATCH results.

The existing 0.70 threshold remains frozen for direct comparisons with the current detector. A new score scale must not be forced into that threshold merely for convenience.

## 8. Immediate implementation order

1. Build the benchmark manifest and common result schema.
2. Implement Candidate A (multi-scale intrinsic surface field) as the first prototype.
3. Implement Candidate B (local patch signatures) independently.
4. Add Candidate C only after A and B have measurable, interpretable results.
5. Run the same transformation ladder against the existing surface path and all candidates.
6. Publish per-case CSV/JSON outputs and a report before deciding whether any method merits integration.

## 9. Explicit non-goals for this milestone

- No lowering of the 0.70 threshold to increase pass rates.
- No silent change to default embedding strength or safety divisor.
- No replacement of the production detector.
- No claim that a match proves ownership, authenticity, archaeological provenance, chain of custody, or legal admissibility.
- No claim of robustness until independent held-out tests support it.

## 10. Decision rule

Promote no candidate based on a single mesh or a headline accuracy number. A candidate advances only if it improves the pre-registered topology-change outcomes on held-out objects while maintaining negative-control performance and acceptable geometric distortion. Otherwise, document the failure and retain the current system as the baseline.
