# Topology-resilient research prototypes

This directory contains experimental watermarking methods. Nothing here is
used by the desktop GUI, production embedding API, or production audit path.

## Candidate A: multi-scale intrinsic surface field

Module: `intrinsic_field.py`

The prototype:

1. Builds a weighted vertex graph from mesh edges.
2. Selects a seed near the area-weighted surface centroid, using local
   rotation-invariant descriptors as tie-breakers.
3. Computes graph-geodesic distance from that seed.
4. Normalizes distance by the maximum seed distance.
5. Generates a key-derived linear combination of 16 broad radial basis
   functions at multiple positions along the normalized geodesic coordinate.
6. Removes the area-weighted mean, normalizes the field, and embeds it as a
   small normal displacement.
7. Detects an aligned candidate by projecting candidate vertices onto the
   original unmarked triangle surface and correlating signed normal offsets
   with the interpolated keyed field.

Example:

```python
from research.topology_resilient.intrinsic_field import (
    embed_intrinsic_field,
    detect_intrinsic_field,
)

marked_vertices, metadata = embed_intrinsic_field(
    vertices, faces, secret_key="research-key", safety_divisor=1000
)

result = detect_intrinsic_field(
    candidate_vertices, candidate_faces, metadata, secret_key="research-key",
    correlation_threshold=0.70,
)
print(result)
```

The metadata object is a research sidecar containing the original geometry,
field, and normals. It is not encrypted, is not a production keyfile, and must
not be used to protect valuable or sensitive assets.

## Known limitations — do not overstate results

- The detector currently assumes the candidate is already aligned. No rigid
  registration, scale normalization, or partial-overlap hypothesis search is
  implemented.
- The first version explicitly rejects disconnected meshes.
- The intrinsic seed uses a deterministic vertex-index fallback for exact
  descriptor ties. Perfectly symmetric geometry can therefore be sensitive
  to vertex reordering.
- The field is a radial function of one geodesic coordinate, not a fully
  general intrinsic surface signal.
- The radial basis functions are correlated. An initial wrong-key experiment
  produced a raw correlation of **0.7364**, above 0.70. Consequently, the
  detector requires both the stored key identity and the correlation gate,
  and exposes `correlation_verdict` separately. The key-identity gate is a
  research control, not proof that the geometric signal alone distinguishes
  keys. Improving the signal's intrinsic key discrimination is an open task.
- The current exact-surface projection relies on the existing triangle-surface
  index and its mesh-size/performance characteristics.
- No claims are made about decimation, smoothing, voxel reconstruction,
  cropping, adversarial removal, or forensic reliability.

## Tests

Run:

```bash
python -m pytest -q tests/research/test_intrinsic_field.py
```

The tests cover deterministic field generation, exact aligned detection,
wrong-key and unmarked controls, linear subdivision transfer, and explicit
rejection of disconnected meshes. They are prototype regression tests, not a
robustness benchmark.

## Next research tasks

1. Improve key discrimination without relying solely on stored key identity.
2. Replace the single geodesic seed with a stable, multi-anchor intrinsic
   representation and test vertex-order invariance.
3. Add rigid registration as a separately measured stage.
4. Evaluate repeated decimation, remeshing, smoothing, cropping, and scanner
   noise trials on held-out source objects.
5. Compare against the existing surface-correspondence baseline using the
   predeclared protocol in `protocol.yaml`.
