# Uploaded real-mesh input inventory — 2026-12-29

**Branch:** `research/topology-resilient-embedding`  
**Purpose:** verify that the newly uploaded OBJ archives are the same 11-mesh inventory used by the earlier real-mesh pilot, and freeze exact input identities before the geometric-fidelity amplitude sweep.

## Input verification

All 11 ZIP archives were opened successfully. Each contains one `model.obj`, one material file, and one texture file. The OBJ vertex and face counts, boundary-edge counts, connected-component counts, degenerate-face counts, and unreferenced-vertex counts were independently parsed from the uploaded files.

| Object | Vertices | Faces | Boundary edges | Components | Degenerate faces | Unreferenced vertices |
|---:|---:|---:|---:|---:|---:|---:|
| 01 | 101,274 | 202,556 | 0 | 1 | 0 | 0 |
| 02 | 45,097 | 90,193 | 3 | 1 | 0 | 0 |
| 03 | 19,307 | 38,638 | 0 | 1 | 0 | 0 |
| 04 | 83,867 | 167,734 | 0 | 1 | 0 | 0 |
| 05 | 19,683 | 39,366 | 0 | 1 | 0 | 0 |
| 06 | 43,467 | 76,647 | 9,925 | 234 | 0 | 0 |
| 07 | 68,810 | 121,194 | 15,760 | 393 | 0 | 0 |
| 08 | 72,962 | 125,929 | 18,953 | 577 | 0 | 0 |
| 09 | 60,886 | 121,768 | 0 | 1 | 0 | 0 |
| 10 | 19,377 | 38,754 | 0 | 1 | 0 | 0 |
| 11 | 71,452 | 120,928 | 20,740 | 682 | 0 | 0 |

No non-manifold edges were found. Objects 06–08 and 11 are fragmented and/or open-boundary meshes. The counts match the previously recorded 11-object inventory exactly, including the three selected benchmark objects (03, 05 and 10).

## Input hashes

SHA-256 values below identify both the uploaded ZIP archive and its extracted OBJ payload. They allow later benchmark results to be tied to the exact inputs.

| Object | Uploaded archive | OBJ SHA-256 |
|---:|---|---|
| 01 | `model-obj(1).zip` | `db043cc7c22b9c7f37b3698b1383bdd1d0f44e232f2d3f0089db0264630ffe74` |
| 02 | `model-obj (1)(1).zip` | `ee168cac1b6e1837de2ea9769ea41ab50405a281261447a23a76117dadaef4d9` |
| 03 | `model-obj (2)(1).zip` | `c25d00cf2419c5786f50a14c934cdb0316fefb8a05ea642ba9e2a6ca6645f785` |
| 04 | `model-obj (3)(1).zip` | `c9a63e3e0c62302a9cbaabf0e180bfb966347b0c9c7edc5409a3b062eb95395d` |
| 05 | `model-obj (4)(1).zip` | `5ab643b1ca47ad9fa9f3b76183090a75cb98918b4959fddc6e57163c9bb96731` |
| 06 | `model-obj (5)(1).zip` | `d8032091ca2a524a8ed1b30ffb2243200e801a13165788414a50d96eea0cae9e` |
| 07 | `model-obj (6)(1).zip` | `c5f0d74028c7de2a46b1249b27861e3ae1ea5d92eeac8d1dcbd76559d058aaf5` |
| 08 | `model-obj (7)(1).zip` | `58bec85367e0b09b832f711dd16ab41c31f1ab7c6e33e8aea9163694f015bf01` |
| 09 | `model-obj (8)(1).zip` | `b01e30fe2884fb4657c105d0c55353876084fc8caabb6e6c2fed99c3b36c1000` |
| 10 | `model-obj (9)(1).zip` | `a9b358cee85e5ae4cd9ce8faefb2b9cea0791287cce0bf5084598120c4c8a17d` |
| 11 | `model-obj (10)(1).zip` | `1409170e2bc5d22b7c376229793aaa7e0763fead0de246ac67036e7026febb83` |

## Amplitude-sweep runner update

The research runner now accepts `--safety-divisor`. It forwards the value to each candidate embedding implementation and records it in every CSV row and the JSON summary. The default remains 1000; no candidate default or production setting was changed.

After placing the extracted files in a directory as `object_01.obj` through `object_11.obj`, run six independent processes (one candidate and amplitude per process):

```bash
for divisor in 1000 250; do
  for method in A B C; do
    python benchmarks/run_research_candidates.py \
      --input-dir /path/to/real_mesh_inventory \
      --out /path/to/fidelity-sweep-${method}-d${divisor} \
      --objects 3,5,10 \
      --noise-repeats 20 \
      --seed 20261229 \
      --methods ${method} \
      --safety-divisor ${divisor}
  done
done
```

The existing 0.70 comparator remains unchanged and exploratory for B/C. Candidate C's threshold is not calibrated. The geometric-fidelity engine continues to use 4,000 deterministic area-weighted samples per direction.

## Execution status and limitations

This record verifies the uploaded source set and the runner's amplitude parameterization. It does **not** claim that the six candidate runs have completed. The current execution environment can inspect the supplied archives but does not contain a checkout of the repository modules, and the connected GitHub interface does not provide a remote arbitrary-command runner. The code changes are being validated by GitHub Actions; the actual A/B/C fidelity sweep must run in a Python environment with this branch checked out and the verified OBJ files available.

The meshes remain engineering test inputs without independently verified archaeological identity, acquisition metadata, or collection provenance. No forensic reliability, authenticity, ownership, or legal admissibility claim follows from this inventory.
