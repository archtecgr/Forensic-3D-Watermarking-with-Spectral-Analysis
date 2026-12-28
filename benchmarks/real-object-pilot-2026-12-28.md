# Real-object spectral watermark pilot — 2026-12-28

## Scope

Eleven uploaded OBJ archives were inspected. A signal-level watermark pilot completed on Objects 01–06. Objects 01–05 used 20 spectral coefficients; Object 06 used 10 because its mesh graph has 234 connected components and the spectral solve was substantially more expensive. Attempts to run the same solve on Object 07 did not complete within the 180-second execution limit. No results are claimed for Objects 07–11 beyond geometry inspection.

This is **not** a full end-to-end forensic audit benchmark. The signal-level pilot used the repository branch's cotangent FEM spectral basis, lumped vertex mass, normal-displacement embedding and mass-weighted payload projection. For the rigid-transform probe, the known transform was inverted before extraction. It therefore isolates spectral signal recovery from ICP registration and nearest-neighbour correspondence. It does not validate the full `run_audit` pipeline.

## Geometry inspection

All 11 OBJ files parsed into triangle meshes. No invalid face indices or zero-area triangles were found. Objects 06, 07, 08 and 11 have substantial open boundaries (9,925; 15,760; 18,953; and 20,740 boundary edges respectively). Object 06 also has 234 connected components. Open boundaries and disconnected fragments can materially affect low-frequency spectral modes and solver cost.

## Signal-level results

At the current exploratory correlation threshold of 0.70:

- Objects 01–05: exact marked meshes scored 1.0; unmarked source meshes scored 0.0; known rigid rotation/translation/uniform-scale probes recovered 1.0 after exact inverse transformation.
- Gaussian noise from 0.1× through 2× the configured displacement scale remained above threshold on Objects 01–05 in this projection-only experiment.
- Wrong-key signals on Objects 01–05 scored between -0.411 and -0.003, all below threshold.
- Object 06: exact and known-transform probes scored 1.0; the 1× noise probe scored 0.6749 (below threshold), and the 2× noise probe scored -0.1739. Its wrong-key control scored 0.1194.

The 0.70 threshold was not calibrated on these objects. These scores are conditional on known vertex correspondence, not independent object-level false-accept/false-reject estimates. Do not interpret five successful objects as evidence of forensic reliability.

## Data provenance gaps

The ZIPs contain generic `model.obj`, `model.mtl`, and `texture.jpg` names. They do not include object identifiers, source URLs, collection records, acquisition method, scan resolution, licence, or permission evidence. The 11 geometry hashes are distinct, but that does not prove they represent 11 independent physical artefacts; duplicate scans or derivatives cannot be excluded.

## Next validation steps

1. Identify each object and record source URL, institution, licence/permission, acquisition method, and whether multiple files derive from one physical object.
2. Investigate fragmentation and repair/segment Objects 06–08 and 11 without altering the untouched originals.
3. Run the exact application audit path, including ICP and nearest-neighbour correspondence, on every eligible object.
4. Add independent negative objects and same-object processing variants; split by physical object, not by mesh file.
5. Pre-register acceptance criteria and freeze the threshold before evaluating held-out objects.

**Conclusion:** the first five meshes show encouraging spectral signal recovery under this controlled, correspondence-known setup. The fragmented Object 06 exposes a noise sensitivity and solver-cost issue. The collection is not yet a defensible archaeological provenance validation dataset.
