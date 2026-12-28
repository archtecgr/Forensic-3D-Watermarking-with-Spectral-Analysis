"""Topology robustness pilot for opt-in consistent-mass v3 watermark keys.

Threshold is intentionally fixed at 0.70. Uses the public full-audit path.
Requires the development dependencies (trimesh and scikit-image).
"""
from __future__ import annotations
import argparse, csv, json, sys, time
from pathlib import Path
import numpy as np
import trimesh

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from mesh_io import load_mesh, save_mesh
from spectral_engine import embed_watermark
from dna_keyfile import save_dna_keyfile
from forensic_audit import run_audit, CORRELATION_THRESHOLD


def as_mesh(vertices, faces):
    mesh = trimesh.Trimesh(vertices=vertices, faces=faces, process=False)
    mesh.update_faces(mesh.nondegenerate_faces())
    mesh.remove_unreferenced_vertices()
    return mesh


def clean_mesh(mesh):
    mesh = mesh.copy()
    mesh.update_faces(mesh.nondegenerate_faces())
    mesh.update_faces(mesh.unique_faces())
    mesh.remove_unreferenced_vertices()
    if not len(mesh.faces):
        raise ValueError("Transformation produced an empty mesh")
    return np.asarray(mesh.vertices), np.asarray(mesh.faces, dtype=np.int64)


def cluster_decimate(vertices, faces, reduction):
    """Deterministic vertex-clustering decimation with degenerate-face cleanup."""
    target = max(4, int(len(vertices) * (1.0 - reduction)))
    lower = vertices.min(axis=0)
    extent = max(float(np.ptp(vertices, axis=0).max()), 1e-12)
    bins = max(2, round(target ** (1.0 / 3.0)))
    best = None
    for _ in range(24):
        _, inverse = np.unique(np.floor((vertices - lower) / (extent / bins)).astype(np.int64),
                               axis=0, return_inverse=True)
        counts = np.bincount(inverse)
        new_vertices = np.zeros((len(counts), 3))
        np.add.at(new_vertices, inverse, vertices)
        new_vertices /= counts[:, None]
        new_faces = inverse[faces]
        valid = ((new_faces[:, 0] != new_faces[:, 1]) &
                 (new_faces[:, 1] != new_faces[:, 2]) &
                 (new_faces[:, 2] != new_faces[:, 0]))
        new_faces = new_faces[valid]
        _, keep = np.unique(np.sort(new_faces, axis=1), axis=0, return_index=True)
        new_faces = new_faces[np.sort(keep)]
        best = (new_vertices, new_faces)
        if abs(len(new_vertices) - target) / target < 0.12:
            break
        bins = max(2, int(bins * (0.88 if len(new_vertices) > target else 1.08)))
    return clean_mesh(as_mesh(*best))


def transformed_cases(vertices, faces, seed):
    mesh = as_mesh(vertices, faces)
    for reduction in (0.25, 0.50, 0.70):
        print(f"  building vertex-cluster decimation {reduction:.0%}", flush=True)
        vv, ff = cluster_decimate(vertices, faces, reduction)
        yield f"decimate_{int(reduction*100)}pct", vv, ff, "topology"
    vv, ff = trimesh.remesh.subdivide(vertices, faces)
    yield "linear_subdivision_1", vv, ff, "topology"
    pitch = float(np.linalg.norm(np.ptp(vertices, axis=0))) / 100.0
    voxel = mesh.voxelized(pitch=pitch).fill()
    vv, ff = clean_mesh(voxel.marching_cubes)
    yield f"voxel_remesh_pitch_{pitch:.5g}", vv, ff, "topology"
    for iterations in (5, 20):
        smoothed = mesh.copy()
        trimesh.smoothing.filter_taubin(smoothed, lamb=0.5, nu=0.53, iterations=iterations)
        vv, ff = clean_mesh(smoothed)
        yield f"taubin_smooth_{iterations}", vv, ff, "geometry"
    cropped = trimesh.intersections.slice_mesh_plane(
        mesh, plane_normal=[1.0, 0.0, 0.0], plane_origin=vertices.mean(axis=0), cap=False)
    vv, ff = clean_mesh(cropped)
    yield "crop_halfspace_x", vv, ff, "partial_overlap"
    edges = mesh.edges_unique
    mean_edge = float(np.mean(np.linalg.norm(vertices[edges[:, 0]] - vertices[edges[:, 1]], axis=1)))
    rng = np.random.default_rng(seed)
    for sigma in (1e-6, 1e-5, 5e-5, 1e-4, 5e-4, 1e-3):
        vv = vertices + rng.normal(0.0, sigma * mean_edge, vertices.shape)
        yield f"scanner_noise_{sigma:g}_mean_edge", vv, faces, "scanner_noise"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--objects", default="3")
    parser.add_argument("--fragmented-icp-objects", default="7,8,11")
    parser.add_argument("--password", required=True)
    parser.add_argument("--threshold", type=float, default=CORRELATION_THRESHOLD)
    parser.add_argument("--methods", default="vertex,surface",
                        help="Comma-separated audit methods: vertex,surface")
    parser.add_argument("--seed", type=int, default=20261229)
    args = parser.parse_args()
    if args.threshold != 0.70:
        parser.error("This milestone freezes the threshold at exactly 0.70")
    methods = [item.strip() for item in args.methods.split(",") if item.strip()]
    if not methods or any(item not in {"vertex", "surface"} for item in methods):
        parser.error("--methods must contain vertex and/or surface")
    output = Path(args.out); output.mkdir(parents=True, exist_ok=True)
    cases_dir = output / "cases"; cases_dir.mkdir(exist_ok=True)
    rows = []

    def audit_case(object_id, name, category, vv, ff, key_path, source_count, method):
        path = cases_dir / f"object_{object_id:02d}_{name}.obj"
        save_mesh(str(path), vv, ff)
        started = time.perf_counter()
        result = run_audit(
            str(path), str(key_path), args.password,
            correlation_threshold=0.70, correspondence_method=method
        )
        return {
            "object": object_id, "case": name, "category": category,
            "correspondence_method": method,
            "source_vertices": source_count, "candidate_vertices": len(vv),
            "candidate_faces": len(ff), "verdict": result.verdict,
            "correlation": result.correlation, "icp_error": result.icp_error,
            "correspondence_p95": result.correspondence_p95,
            "unique_coverage": result.unique_coverage,
            "seconds": time.perf_counter() - started, "details": result.details,
        }

    def persist():
        if rows:
            with (output / "topology-robustness.csv").open("w", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
                writer.writeheader(); writer.writerows(rows)

    for object_id in (int(x) for x in args.objects.split(",") if x):
        source = Path(args.input_dir) / f"object_{object_id:02d}.obj"
        vertices, faces = load_mesh(str(source))
        marked, metadata = embed_watermark(
            vertices, faces, f"topology-v3-owner-{args.seed}-{object_id}",
            num_coefficients=10, safety_divisor=1000, mass_scheme="consistent")
        key_path = output / f"object_{object_id:02d}_v3.dna.npz"
        save_dna_keyfile(str(key_path), metadata, args.password)
        for method in methods:
            rows.append(audit_case(object_id, "exact_marked", "positive",
                                   marked, faces, key_path, len(vertices), method))
            persist()
        for name, vv, ff, category in transformed_cases(marked, faces, args.seed + object_id):
            for method in methods:
                rows.append(audit_case(
                    object_id, name, category, vv, ff, key_path, len(vertices), method
                ))
                persist()
                print(f"Object {object_id:02d} {name} [{method}]: {rows[-1]['verdict']} "
                      f"(r={rows[-1]['correlation']:.4f})", flush=True)

    for object_id in (int(x) for x in args.fragmented_icp_objects.split(",") if x):
        source = Path(args.input_dir) / f"object_{object_id:02d}.obj"
        vertices, faces = load_mesh(str(source))
        marked, metadata = embed_watermark(
            vertices, faces, f"topology-v3-owner-{args.seed}-{object_id}",
            num_coefficients=10, safety_divisor=1000, mass_scheme="consistent")
        key_path = output / f"object_{object_id:02d}_fragmented_v3.dna.npz"
        save_dna_keyfile(str(key_path), metadata, args.password)
        permutation = np.random.default_rng(args.seed + 1000 + object_id).permutation(len(vertices))
        inverse = np.empty_like(permutation); inverse[permutation] = np.arange(len(vertices))
        for method in methods:
            rows.append(audit_case(
                object_id, "fragmented_vertex_permutation", "positive",
                marked[permutation], inverse[faces], key_path, len(vertices), method
            ))
            persist()
            print(f"Fragmented Object {object_id:02d} [{method}]: {rows[-1]['verdict']} "
                  f"(r={rows[-1]['correlation']:.4f})", flush=True)

    summary = {
        "threshold": 0.70, "mass_scheme": "consistent", "keyfile_format_version": 3,
        "seed": args.seed, "methods": methods, "cases": rows,
        "caveat": "Engineering pilot only; source meshes are not verified independent archaeological objects.",
    }
    (output / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps({"threshold": 0.70, "trials": len(rows),
                      "matches": sum(r["verdict"] == "WATERMARK MATCH" for r in rows),
                      "no_matches": sum(r["verdict"] == "NO MATCH" for r in rows),
                      "inconclusive": sum(r["verdict"] == "INCONCLUSIVE" for r in rows)}, indent=2))


if __name__ == "__main__":
    main()
