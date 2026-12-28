"""Synthetic end-to-end benchmark for spectral 3D watermark detection.

This is a reproducible engineering benchmark, not an archaeological validation
study. It measures the current pipeline across multiple synthetic shape families.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import platform
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
import scipy

from dna_keyfile import save_dna_keyfile
from forensic_audit import run_audit, CORRELATION_THRESHOLD
from generate_test_mesh import generate_sphere, generate_torus
from mesh_io import save_mesh
from spectral_engine import (
    compute_average_edge_length,
    compute_vertex_normals,
    embed_watermark,
    generate_watermark_payload,
)


def wilson_interval(successes: int, trials: int, z: float = 1.959963984540054):
    if trials == 0:
        return [None, None]
    if successes == 0:
        return [0.0, (z * z) / (trials + z * z)]
    if successes == trials:
        return [trials / (trials + z * z), 1.0]
    p = successes / trials
    denom = 1.0 + z * z / trials
    center = (p + z * z / (2 * trials)) / denom
    half = z * math.sqrt((p * (1 - p) / trials) + z * z / (4 * trials * trials)) / denom
    return [max(0.0, center - half), min(1.0, center + half)]


def auc_rank(positive_scores, negative_scores):
    p = np.asarray(positive_scores, dtype=float)
    n = np.asarray(negative_scores, dtype=float)
    if not len(p) or not len(n):
        return None
    comparisons = p[:, None] - n[None, :]
    return float((np.count_nonzero(comparisons > 0) + 0.5 * np.count_nonzero(comparisons == 0)) / comparisons.size)


def best_youden_threshold(positive_scores, negative_scores):
    scores = np.unique(np.concatenate((positive_scores, negative_scores)))
    if not len(scores):
        return None
    candidates = np.concatenate(([float(scores.min()) - 1e-12], scores, [float(scores.max()) + 1e-12]))
    best = (-np.inf, None)
    for threshold in candidates:
        tpr = float(np.mean(np.asarray(positive_scores) >= threshold))
        fpr = float(np.mean(np.asarray(negative_scores) >= threshold))
        if tpr - fpr > best[0]:
            best = (tpr - fpr, float(threshold))
    return best[1]


def _irregularize_sphere(vertices):
    radius = np.linalg.norm(vertices, axis=1)
    theta = np.arctan2(vertices[:, 2], vertices[:, 0])
    phi = np.arccos(np.clip(vertices[:, 1] / np.maximum(radius, 1e-12), -1.0, 1.0))
    modulation = 1.0 + 0.12 * np.sin(3.0 * theta + 0.4) * np.sin(2.0 * phi) + 0.06 * np.cos(5.0 * phi + theta)
    return vertices * modulation[:, None] * np.array([1.10, 0.90, 0.68])


def build_mesh_families(low_resolution=False):
    sphere_v, sphere_f = generate_sphere(radius=1.0, segments=24, rings=12)
    ellipsoid_v = sphere_v * np.array([1.25, 0.90, 0.65])
    irregular_v = _irregularize_sphere(sphere_v)

    torus_v, torus_f = generate_torus(
        major_radius=1.5, minor_radius=0.45, major_segments=24, minor_segments=12
    )
    torus_v = torus_v * np.array([1.20, 0.92, 0.70])

    return {
        "ellipsoid": (ellipsoid_v, sphere_f),
        "irregular_surface": (irregular_v, sphere_f),
        "elliptic_torus": (torus_v, torus_f),
    }


def build_low_resolution_variant(family):
    if family in ("ellipsoid", "irregular_surface"):
        vertices, faces = generate_sphere(radius=1.0, segments=12, rings=6)
        if family == "ellipsoid":
            vertices = vertices * np.array([1.25, 0.90, 0.65])
        else:
            vertices = _irregularize_sphere(vertices)
        return vertices, faces
    vertices, faces = generate_torus(
        major_radius=1.5, minor_radius=0.45, major_segments=12, minor_segments=6
    )
    return vertices * np.array([1.20, 0.92, 0.70]), faces


def audit_case(name, family, label, vertices, faces, keyfile, password, workdir, threshold):
    path = Path(workdir) / (name.replace("/", "_").replace(" ", "_") + ".obj")
    save_mesh(str(path), vertices, faces)
    result = run_audit(str(path), str(keyfile), password, correlation_threshold=threshold)
    return {
        "mesh_family": family,
        "case": name,
        "label": label,
        "verdict": result.verdict,
        "correlation": float(result.correlation),
        "icp_error": float(result.icp_error),
        "correspondence_p95": float(result.correspondence_p95),
        "unique_coverage": float(result.unique_coverage),
        "rms_displacement": float(result.rms_displacement),
        "accepted": bool(result.verdict == "WATERMARK MATCH"),
        "details": result.details,
    }


def simulate_null_correlations(owner_payload, trials, rng):
    k = len(owner_payload)
    samples = rng.standard_normal((trials, k))
    samples -= samples.mean(axis=1, keepdims=True)
    target = owner_payload - np.mean(owner_payload)
    denom = np.linalg.norm(samples, axis=1) * np.linalg.norm(target)
    return (samples @ target) / np.maximum(denom, np.finfo(float).tiny)


def run(args):
    rng = np.random.default_rng(args.seed)
    threshold = args.threshold
    password = "benchmark-only-password"
    families = build_mesh_families()
    family_names = list(families)
    rows = []
    null_by_family = {}

    with tempfile.TemporaryDirectory(prefix="forensic3d-benchmark-") as workdir:
        outdir = Path(args.out)
        outdir.mkdir(parents=True, exist_ok=True)

        for family_index, (family, (vertices, faces)) in enumerate(families.items()):
            owner_key = f"synthetic-owner-{family}-{args.seed}"
            marked, metadata = embed_watermark(
                vertices, faces, owner_key, num_coefficients=args.coefficients,
                safety_divisor=args.safety_divisor
            )
            keyfile = outdir / f"{family}-owner.dna.npz"
            save_dna_keyfile(str(keyfile), metadata, password)

            prefix = family + "_"
            rows.append(audit_case(prefix + "positive_exact", family, "positive", marked, faces, keyfile, password, workdir, threshold))

            ax, ay, az = 0.12, -0.08, 0.17
            rx = np.array([[1, 0, 0], [0, np.cos(ax), -np.sin(ax)], [0, np.sin(ax), np.cos(ax)]])
            ry = np.array([[np.cos(ay), 0, np.sin(ay)], [0, 1, 0], [-np.sin(ay), 0, np.cos(ay)]])
            rz = np.array([[np.cos(az), -np.sin(az), 0], [np.sin(az), np.cos(az), 0], [0, 0, 1]])
            rotation = rz @ ry @ rx
            transformed = 1.35 * (marked @ rotation.T) + np.array([3.2, -1.7, 0.8])
            rows.append(audit_case(prefix + "positive_rigid_uniform_scale", family, "positive", transformed, faces, keyfile, password, workdir, threshold))

            for multiplier in (0.1, 0.25, 0.5, 1.0, 2.0):
                noisy = marked + rng.normal(0.0, multiplier * metadata["displacement_scale"], marked.shape)
                label = "stress" if multiplier > 1.0 else "positive"
                rows.append(audit_case(
                    prefix + f"{label}_gaussian_noise_{multiplier:g}x_signal",
                    family, label, noisy, faces, keyfile, password, workdir, threshold
                ))

            rows.append(audit_case(prefix + "negative_unwatermarked_same_mesh", family, "negative", vertices, faces, keyfile, password, workdir, threshold))

            basis = metadata["eigenvectors"]
            normals = compute_vertex_normals(vertices, faces)
            for i in range(args.wrong_key_trials):
                wrong_payload = generate_watermark_payload(
                    f"impostor-key-{args.seed}-{family}-{i}", args.coefficients
                )
                displacement = basis @ wrong_payload
                displacement /= max(float(np.max(np.abs(displacement))), np.finfo(float).tiny)
                impostor = vertices + normals * (displacement[:, None] * metadata["displacement_scale"])
                rows.append(audit_case(
                    prefix + f"negative_wrong_payload_{i:04d}", family, "negative",
                    impostor, faces, keyfile, password, workdir, threshold
                ))

            other_family = family_names[(family_index + 1) % len(family_names)]
            other_vertices, other_faces = families[other_family]
            rows.append(audit_case(
                prefix + "negative_unrelated_shape", family, "negative",
                other_vertices, other_faces, keyfile, password, workdir, threshold
            ))

            low_v, low_f = build_low_resolution_variant(family)
            rows.append(audit_case(
                prefix + "stress_lower_resolution_remesh", family, "stress",
                low_v, low_f, keyfile, password, workdir, threshold
            ))

            null_scores = simulate_null_correlations(metadata["payload"], args.null_trials, rng)
            null_false_accepts = int(np.count_nonzero(null_scores >= threshold))
            null_by_family[family] = {
                "trials": args.null_trials,
                "false_accepts_at_threshold": null_false_accepts,
                "false_accept_rate": null_false_accepts / args.null_trials,
                "false_accept_wilson_95": wilson_interval(null_false_accepts, args.null_trials),
            }

    positive_scores = [r["correlation"] for r in rows if r["label"] == "positive"]
    negative_scores = [r["correlation"] for r in rows if r["label"] == "negative"]
    positive_count = len(positive_scores)
    negative_count = len(negative_scores)
    false_rejects = sum(r["label"] == "positive" and not r["accepted"] for r in rows)
    false_accepts = sum(r["label"] == "negative" and r["accepted"] for r in rows)

    by_family = {}
    for family in family_names:
        family_rows = [r for r in rows if r["mesh_family"] == family]
        p_scores = [r["correlation"] for r in family_rows if r["label"] == "positive"]
        n_scores = [r["correlation"] for r in family_rows if r["label"] == "negative"]
        p_rejects = sum(r["label"] == "positive" and not r["accepted"] for r in family_rows)
        n_accepts = sum(r["label"] == "negative" and r["accepted"] for r in family_rows)
        by_family[family] = {
            "vertices": len(families[family][0]),
            "faces": len(families[family][1]),
            "positive_trials": len(p_scores),
            "negative_trials": len(n_scores),
            "false_rejects": p_rejects,
            "false_reject_rate": p_rejects / len(p_scores) if p_scores else None,
            "false_accepts": n_accepts,
            "false_accept_rate": n_accepts / len(n_scores) if n_scores else None,
            "roc_auc": auc_rank(p_scores, n_scores),
            "stress_trials_excluded_from_rates": sum(r["label"] == "stress" for r in family_rows),
        }

    total_null_trials = sum(v["trials"] for v in null_by_family.values())
    total_null_false_accepts = sum(v["false_accepts_at_threshold"] for v in null_by_family.values())
    summary = {
        "benchmark_type": "multi-family synthetic controlled engineering benchmark",
        "warning": "Not an archaeological validation study; do not use these results to claim forensic/legal reliability.",
        "seed": args.seed,
        "python": platform.python_version(),
        "numpy": np.__version__,
        "scipy": scipy.__version__,
        "mesh_families": by_family,
        "watermark": {"coefficients": args.coefficients, "safety_divisor": args.safety_divisor},
        "threshold": threshold,
        "end_to_end": {
            "positive_trials": positive_count,
            "negative_trials": negative_count,
            "stress_trials_excluded_from_rates": sum(r["label"] == "stress" for r in rows),
            "false_rejects": false_rejects,
            "false_reject_rate": false_rejects / positive_count if positive_count else None,
            "false_reject_wilson_95": wilson_interval(false_rejects, positive_count),
            "false_accepts": false_accepts,
            "false_accept_rate": false_accepts / negative_count if negative_count else None,
            "false_accept_wilson_95": wilson_interval(false_accepts, negative_count),
            "roc_auc": auc_rank(positive_scores, negative_scores),
            "exploratory_youden_threshold": best_youden_threshold(positive_scores, negative_scores),
        },
        "independent_null_score_simulation": {
            "trials": total_null_trials,
            "false_accepts_at_threshold": total_null_false_accepts,
            "false_accept_rate": total_null_false_accepts / total_null_trials if total_null_trials else None,
            "false_accept_wilson_95": wilson_interval(total_null_false_accepts, total_null_trials),
            "per_mesh_family": null_by_family,
            "interpretation": "Random-vector matched-filter null only; not a substitute for independent negative meshes.",
        },
        "cases": rows,
    }

    outdir = Path(args.out)
    outdir.mkdir(parents=True, exist_ok=True)
    json_path = outdir / "benchmark-results.json"
    csv_path = outdir / "benchmark-cases.csv"
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=[k for k in rows[0] if k != "details"])
        writer.writeheader()
        for row in rows:
            writer.writerow({k: v for k, v in row.items() if k != "details"})

    print(json.dumps({k: v for k, v in summary.items() if k != "cases"}, indent=2))
    print("\\nPer-case results:")
    for row in rows:
        print(
            f"{row['mesh_family']:18s} {row['label']:8s} {row['case']:48s} "
            f"{row['verdict']:12s} r={row['correlation']:.4f} "
            f"ICP={row['icp_error']:.5f} p95={row['correspondence_p95']:.5f}"
        )
    print(f"Detailed cases: {csv_path}")
    print(f"Full report: {json_path}")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="benchmark-results")
    parser.add_argument("--seed", type=int, default=20261228)
    parser.add_argument("--coefficients", type=int, default=20)
    parser.add_argument("--safety-divisor", type=float, default=1000.0)
    parser.add_argument("--threshold", type=float, default=CORRELATION_THRESHOLD)
    parser.add_argument("--wrong-key-trials", type=int, default=100)
    parser.add_argument("--null-trials", type=int, default=10000)
    args = parser.parse_args()
    if args.coefficients < 3 or args.wrong_key_trials < 1 or args.null_trials < 1:
        parser.error("Use at least 3 coefficients and positive trial counts.")
    run(args)


if __name__ == "__main__":
    main()
