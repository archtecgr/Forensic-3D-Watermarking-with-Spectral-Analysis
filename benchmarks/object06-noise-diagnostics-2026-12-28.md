# Object 06 noise diagnostics and follow-up experiments — 28 December 2026

## Scope

This note records follow-up engineering experiments on the existing draft branch. No production audit code, correlation threshold, or keyfile format was changed. The experiments use benchmark-only keyfiles and the 11 OBJ files supplied for the earlier pilot. They do not establish archaeological provenance, legal ownership, or forensic reliability.

## CI status

The branch head ae71e971c51620945d6bd35dbfae5c5513f7c8f6 completed GitHub Actions run [52368101345](https://github.com/archtecgr/Forensic-3D-Watermarking-with-Spectral-Analysis/actions/runs/52368101345) successfully:

- Python 3.10 tests: passed.
- Python 3.11 tests: passed.
- Python 3.12 tests: passed.
- Controlled multi-family synthetic benchmark: passed.

The synthetic benchmark artifact reported 18/18 positive cases accepted, 0/306 negative cases accepted, ROC AUC 1.0, and a 95% Wilson upper bound of about 1.24% for the observed 0/306 false-accept count. These are controlled synthetic cases, not independent physical archaeological objects.

## Object 06: root-cause evidence

Object 06 contains 43,467 vertices, 76,647 faces, 234 connected components, and 9,925 boundary edges. Its lumped vertex-area mass distribution is unusually concentrated:

- Vertex index 43,296 has lumped mass 7,038.76.
- It belongs to component 230, which has 153 vertices and total mass 21,116.28.
- The vertex is incident to 152 faces and alone carries about one-third of that component's total lumped mass.
- Three of the ten selected spectral modes are localized on component 230.

For independent, equal-variance per-vertex displacement noise, the coefficient projection variance for mode j is proportional to the sum over vertices of (mass × eigenvector value) squared. The ten current mode variance factors are approximately:

[2.72, 110.53, 3.28, 3.01, 2.75, 2.73, 110.46, 2.78, 3.99, 2392.48]

Relative to the median mode variance, two modes are about 35 times higher and one is about 762 times higher. This is a plausible numerical explanation for the highly variable noise scores. It is a diagnostic proxy under an iid vertex-noise assumption, not a calibrated error probability.

A read-only diagnostic utility was added at benchmarks/diagnose_spectral_noise.py. It checks that the supplied baseline geometry exactly matches the keyfile and reports component-localized modes, mass concentration, and projected-noise variance factors. It does not modify any data.

## Experimental consistent-mass prototype

A separate local prototype used the standard linear-triangle consistent FEM mass matrix, with element block area/12 × [[2,1,1],[1,2,1],[1,1,2]], to compute the generalized spectral basis and project the recovered displacement. This prototype is not yet part of the repository's production code.

For Object 06:

- The new basis was mass-orthonormal to a maximum absolute Gram-matrix error of 4.44e-16.
- The largest projected-noise variance factor fell from about 2392.48 to 78.55.
- The exact marked-mesh score was 0.99999.
- The wrong-payload score was 0.61386, still below the unchanged 0.70 threshold and close to the prior lumped-mass wrong-key score (0.61519).

The same 20 seeded Gaussian perturbation arrays were evaluated against a freshly embedded consistent-mass watermark, using direct indexed correspondence and rigid alignment. Results at threshold 0.70:

| Noise amplitude | Existing lumped-mass basis | Consistent-mass prototype |
|---:|---:|---:|
| 0.5× | 3/20 rejected | 0/20 rejected |
| 1× | 5/20 rejected | 0/20 rejected |
| 2× | 9/20 rejected | 1/20 rejected |

This is promising, but it is not a full run_audit evaluation: the prototype used direct indexed correspondence and has not yet been integrated with keyfile serialization, ICP, or the complete audit quality gates. The 2× level remains a stress test, not a normal operating claim.

### Preliminary synthetic check

A separate direct-projection check using the consistent-mass basis covered three synthetic families. It used 102 wrong-payload controls per family (306 total), with zero false accepts and maximum wrong-payload scores of 0.510 (ellipsoid), 0.487 (irregular surface), and 0.561 (elliptic torus). Ten noise realizations per family passed at 0.5×; at 1× there were 3 rejections across the 30 trials; the 2× stress level produced 27 rejections across 30 trials. This is an exploratory prototype check, not the existing CI benchmark and not a complete audit-path validation.

### Performance limitation

The first straightforward consistent-mass implementation took about 15.3 seconds to compute Object 06's basis and 22.9 seconds for Object 07. An initial run on Object 08 did not finish within a 300-second execution limit. The current component-by-component generalized eigensolver therefore needs substantial optimization before a global switch could be considered. A selective/adaptive component strategy may be more practical, but it has not been validated.

## Expanded ICP vertex-order tests

The existing full audit path was also tested on three additional fragmented meshes after randomly permuting vertex order and updating face indices. All three passed:

| Object | Correlation | ICP residual | p95 correspondence distance | Unique coverage | Runtime |
|---:|---:|---:|---:|---:|---:|
| 07 | 0.997954 | 5.25e-9 | 2.43e-6 | 88.1% | 4.38 s |
| 08 | 0.999664 | 1.67e-9 | 2.90e-6 | 86.3% | 6.98 s |
| 11 | 0.999728 | 1.36e-8 | 7.79e-7 | 84.6% | 5.02 s |

These are successful vertex-index permutation tests, not topology-changing remeshing tests. They do not establish robustness to decimation, cropping, smoothing, partial overlap, or scanner-specific acquisition noise.

## Decision and next work

1. Keep the current production algorithm and threshold unchanged for now. The consistent-mass prototype is promising but has not passed the complete audit and keyfile compatibility tests.
2. Optimize the consistent-mass component solver, ideally avoiding generalized eigensolves for components that cannot enter the selected low-frequency spectrum.
3. Add a versioned keyfile representation for the mass-weighted basis (or an equivalent compact representation) before integrating the new projection. Preserve loading of existing v2 keyfiles.
4. Run the full audit path on all supplied meshes with the prototype, including wrong-key and unmarked controls, and compare the same seeded perturbations.
5. Extend attacks to remeshing, decimation, smoothing, cropping, and partial overlap; the vertex-order tests above cover only index permutation.
6. Keep the threshold frozen for held-out testing. Do not tune it using these 11 meshes or synthetic controls.

**Conclusion:** Object 06's failure pattern is now tied to a measurable mass-concentration problem in one disconnected component. The consistent-mass prototype substantially improves its repeated noise results without materially increasing the observed wrong-key score, but its performance and full-pipeline integration remain unresolved. No production code or threshold change is justified yet.
