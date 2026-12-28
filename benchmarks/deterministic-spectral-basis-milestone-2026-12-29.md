# Deterministic spectral-basis milestone — 2026-12-29

## Summary

The follow-up topology-transfer investigation exposed a reproducibility issue in spectral embedding: eigenvectors are not uniquely oriented, and repeated eigenvalues allow arbitrary rotations within their eigenspaces. A payload projected onto an arbitrary solver basis can therefore produce a different geometric displacement field for the same mesh and secret key.

The code now:
- Supplies a deterministic initial vector to each sparse ARPACK solve.
- Canonicalizes the sign of isolated eigenmodes.
- Canonicalizes repeated eigenspaces using a deterministic, vertex-ordered, pivoted Gram-Schmidt construction in the FEM mass inner product.
- Applies the same policy to both the default lumped-mass path and opt-in consistent-mass path.
- Leaves existing keyfile formats and stored-basis audit extraction unchanged.

## Reproducibility checks

Repeated embeddings were run in three separate Python processes with identical mesh bytes, key, coefficient count and safety divisor.

| Input | Mass scheme | SHA-256 of marked vertex array |
|---|---|---|
| User-supplied Object 03 | Consistent | `b5aecf490a944c4df2b843eab15b6c17cfe0cdcad3d93e2a1b011023289ed8c6` |
| Symmetric synthetic sphere | Consistent | `e3ea27b52845f616d22faef7e5ea56a584e09c76cd62712ff6feea50ae1b6eb7` |

Each hash was identical across all three independent processes. A regression test also embeds the same symmetric mesh twice under both mass schemes and asserts identical outputs.

On the symmetric sphere regression mesh, the canonicalized consistent-mass basis retained M-orthonormality to approximately (6.0\times10^{-16}), with relative generalized-eigen residual approximately (7.6\times10^{-10}).

## Validation after the change

- Local test suite: **26 passed**.
- A reduced synthetic end-to-end smoke benchmark completed at the frozen 0.70 threshold:
  - 18 positive trials, 21 negative trials, 6 stress trials.
  - 0 false rejects among the positive trials.
  - 0 false accepts among the negative trials.
  - ROC AUC 1.0.
  - 1 of 3,000 random coefficient-vector null scores exceeded threshold. This null simulation is not an end-to-end mesh false-accept rate.
- Full GitHub Actions benchmark [run 52396834607](https://github.com/archtecgr/Forensic-3D-Watermarking-with-Spectral-Analysis/actions/runs/52396834607) completed successfully: **18/18 positive cases accepted, 0/306 negative cases accepted, 6 stress probes, ROC AUC 1.0**. The 95% Wilson upper bound for the observed end-to-end negative false-accept rate is approximately **1.24%**. The 30,000-trial random coefficient-vector null simulation had 7 scores above threshold (0.0233%); this is not an end-to-end mesh false-accept estimate.

The reduced smoke benchmark used five wrong-payload controls per shape family. It is not a replacement for the larger CI benchmark.

## Compatibility and interpretation

- Existing v2/v3 keyfiles remain readable and continue to carry their own stored eigenbasis. Their audit results do not depend on recomputing a new basis.
- No keyfile schema or encryption change was made.
- The 0.70 threshold remains frozen.
- The default API/GUI remain on lumped mass; consistent mass remains opt-in.
- No claim is made that this resolves decimation, smoothing, cropping or voxel-remeshing signal loss. The previous topology-transfer experiment is not promoted: candidate-field interpolation did not demonstrate a reliable improvement over the existing surface projection.
- The branch remains isolated and the PR remains draft/unmerged.

These are software reproducibility and controlled engineering checks, not archaeological provenance, ownership, chain-of-custody, legal or courtroom validation.
