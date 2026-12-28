# Forensic 3D Watermarking Suite

A research-oriented desktop application for embedding and checking spectral
watermark signals in triangulated 3D meshes.

> **Research status:** A watermark match is technical evidence that a signal
> resembles the keyfile payload. It is not mathematical proof of ownership,
> legal authorship, or chain of custody. Detection thresholds and robustness
> claims must be validated on representative datasets before forensic or legal
> use.

## Current capabilities

- OBJ and STL (ASCII/binary) geometry import and export.
- Spectral watermark embedding using a cotangent FEM Laplace--Beltrami
  generalized eigenproblem.
- Password-protected, authenticated .dna.npz keyfiles using AES-256-GCM.
- Rigid ICP alignment, nearest-vertex correspondence, and an experimental triangle-surface correspondence mode.
- PyQt5 desktop interface.

The importer/exporter is geometry-only: OBJ materials, UV coordinates, normals,
groups, and other scene metadata are not preserved. OBJ polygon triangulation
uses a fan and is intended for convex polygons; triangulate concave polygons
before import.

## Requirements

- Python 3.10–3.12
- Windows, macOS, or Linux with a supported PyQt5 environment

## Install and run

    git clone https://github.com/archtecgr/Forensic-3D-Watermarking-with-Spectral-Analysis.git
    cd Forensic-3D-Watermarking-with-Spectral-Analysis
    python -m venv .venv
    # Windows: .venv\Scripts\activate
    # macOS/Linux: source .venv/bin/activate
    python -m pip install --upgrade pip
    pip install -r requirements.txt
    python main.py

For development and tests:

    pip install -r requirements-dev.txt
    python -m pytest -q

## Protecting a mesh

1. Open Protect and load an OBJ or STL file.
2. Enter a secret watermark key and a strong keyfile password (at least
   8 characters).
3. Select the number of spectral modes.
4. Keep the default safety divisor at **1000** initially. This caps the
   maximum normal displacement at approximately 0.1% of the mean edge length.
   Lower divisors create a stronger but more visible signal; higher divisors
   reduce visibility and may reduce detection reliability.
5. Inject the watermark and keep the .dna.npz keyfile in a secure location.

The GUI asks before replacing output files. Do not distribute the keyfile with
the watermarked model.

## Auditing a candidate

1. Open Audit, choose the candidate model and matching .dna.npz keyfile.
2. Enter the keyfile password.
3. Review the correlation, ICP residual, correspondence quality, and verdict.

The default 0.70 correlation threshold is a conservative starting setting, not
a statistically calibrated operating point. Before relying on it, build
positive and negative control sets, measure false-accept and false-reject
rates, and select a threshold from a documented ROC/DET analysis. A
non-match or inconclusive result does not prove that a model is unrelated.

The default nearest-vertex audit path is intended for topology-preserving
exports and modest geometric changes. An opt-in experimental surface path is
available through `run_audit(..., correspondence_method="surface")`. It uses
area-weighted normalization, triangle-surface ICP, barycentric point-to-triangle
projection, bidirectional overlap checks, and confidence-weighted spectral
projection. For ordinary meshes it uses a radius-bounded exact triangle search;
for large or highly fragmented meshes it uses a 64-nearest-triangle-centroid
local search for scalability. The result exposes
`correspondence_approximate` when this latter mode is used.

The surface path improved subdivision and scanner-noise behavior in the current
engineering pilot, but decimation and smoothing still damaged the watermark
signal, while cropping could prevent reliable registration. It is experimental:
do not interpret its results as validated forensic reliability. The GUI and
default API remain on the vertex/lumped-mass path.

## Security and keyfile compatibility

Keyfile formats **v2** and **v3** encrypt all metadata—including the original
mesh, faces, spectral basis, eigenvalues, and payload—with AES-256-GCM.
Password-based key derivation uses PBKDF2-HMAC-SHA256 with a 600,000-iteration
work factor, a random salt, and a unique nonce per file. Authentication detects
wrong passwords and ciphertext modification. The default lumped-mass method
continues to create v2 files. The optional consistent-mass method creates v3
files and stores the mass-projected basis `M @ U` required for extraction.

The reader remains backward-compatible with authenticated v2 files. Legacy
v1 keyfiles used a custom unauthenticated XOR scheme and stored source geometry
in plaintext. They are intentionally rejected; re-protect the original source
mesh to create a new authenticated keyfile. Do not delete the original source
mesh until the new protection run and audit have been verified.

## Algorithm notes

The default spectral solver uses a positive-semidefinite cotangent stiffness
matrix and lumped vertex-area mass matrix. The optional consistent-mass path
uses the linear-triangle FEM mass matrix and a component-aware two-pass solver;
it stores `M @ U` rather than the full mass matrix in the v3 keyfile. Both solve
`L phi = lambda M phi` and filter near-zero modes, including multiple null
modes on disconnected components. PCA whitening is not used for forensic
normalization because it can erase aspect-ratio evidence and amplify noise on
planar surfaces. ICP reports its post-update residual.

## Validation

Automated tests cover Laplacian sign/symmetry, non-zero spectral modes,
keyfile round-trips and authentication failures, OBJ relative indices, STL
vertex welding, correlation input validation, and rigid ICP alignment. CI runs
these tests on Python 3.10, 3.11, and 3.12.

These tests do **not** establish detection accuracy, robustness to attacks,
statistical false-accept rates, or suitability as courtroom evidence. Those
require a separately designed benchmark with representative meshes and
independent controls.

## License

MIT. See LICENSE.


## Synthetic benchmark

A reproducible synthetic engineering benchmark is available at
[benchmarks/README.md](benchmarks/README.md). Run it with:

    python benchmarks/run_benchmark.py --out benchmark-results

The benchmark reports end-to-end positive/negative controls, ROC AUC,
false-accept/false-reject estimates with Wilson intervals, and a separate
random-vector null simulation. GitHub Actions runs it after the unit-test
matrix and uploads the JSON and CSV reports as an artifact.

Synthetic results are not evidence of archaeological forensic validity.
Real-world evaluation requires independent object-level datasets, held-out
specimens, documented acquisition and processing conditions, and pre-registered
acceptance criteria.
