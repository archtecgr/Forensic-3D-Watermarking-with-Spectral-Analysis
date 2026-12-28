"""End-to-end engineering pilot for user-supplied OBJ meshes.

This script embeds fresh benchmark-only watermarks, creates authenticated v2/v3
keyfiles, and evaluates the complete run_audit path. It is not an archaeological
provenance validation study. Keep the original source meshes unchanged.
"""
from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
import sys
import time
import traceback
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dna_keyfile import save_dna_keyfile
from forensic_audit import run_audit, CORRELATION_THRESHOLD
from mesh_io import load_mesh, save_mesh
from spectral_engine import embed_watermark, generate_watermark_payload


def rigid_uniform_transform(vertices):
    ax, ay, az = 0.12, -0.08, 0.17
    rx = np.array([[1, 0, 0], [0, np.cos(ax), -np.sin(ax)],
                   [0, np.sin(ax), np.cos(ax)]])
    ry = np.array([[np.cos(ay), 0, np.sin(ay)], [0, 1, 0],
                   [-np.sin(ay), 0, np.cos(ay)]])
    rz = np.array([[np.cos(az), -np.sin(az), 0],
                   [np.sin(az), np.cos(az), 0], [0, 0, 1]])
    return 1.35 * (vertices @ (rz @ ry @ rx).T) + np.array([3.2, -1.7, 0.8])


def audit_variant(object_id, variant, label, vertices, faces, keyfile,
                  password, workdir, threshold):
    mesh_path = workdir / f"object_{object_id:02d}_{variant}.obj"
    save_mesh(str(mesh_path), vertices, faces)
    started = time.perf_counter()
    result = run_audit(str(mesh_path), str(keyfile), password,
                       correlation_threshold=threshold)
    return {
        "object": object_id,
        "variant": variant,
        "label": label,
        "verdict": result.verdict,
        "correlation": float(result.correlation),
        "icp_error": float(result.icp_error),
        "correspondence_p95": float(result.correspondence_p95),
        "unique_coverage": float(result.unique_coverage),
        "rms_displacement": float(result.rms_displacement),
        "accepted": result.verdict == "WATERMARK MATCH",
        "seconds": time.perf_counter() - started,
        "details": result.details,
    }


def write_progress(out, rows):
    if not rows:
        return
    with (out / "real-mesh-cases.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", required=True,
                        help="Directory containing object_01.obj, object_02.obj, ...")
    parser.add_argument("--out", default="real-mesh-results")
    parser.add_argument("--password", required=True,
                        help="Temporary benchmark keyfile password (8+ characters)")
    parser.add_argument("--threshold", type=float, default=CORRELATION_THRESHOLD)
    parser.add_argument("--coefficients", type=int, default=10)
    parser.add_argument("--mass-scheme", choices=("lumped", "consistent"), default="lumped")
    parser.add_argument("--safety-divisor", type=float, default=1000.0)
    parser.add_argument("--seed", type=int, default=20261228)
    parser.add_argument("--objects", default="all",
                        help="Comma-separated object IDs, or 'all'")
    parser.add_argument("--noise-multipliers", default="0.5,1.0,2.0")
    parser.add_argument("--noise-repeats", type=int, default=1)
    parser.add_argument("--icp-reorder-objects", default="",
                        help="Optional comma-separated IDs for vertex-order ICP probes")
    parser.add_argument("--embed-only", action="store_true",
                        help="Create owner/wrong-payload keyfiles without running audits")
    args = parser.parse_args()

    if args.noise_repeats < 1:
        parser.error("--noise-repeats must be at least 1")
    input_dir = Path(args.input_dir)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    workdir = out / "cases"
    workdir.mkdir(exist_ok=True)
    files = sorted(input_dir.glob("object_*.obj"))
    if args.objects != "all":
        wanted = {int(value) for value in args.objects.split(",")}
        files = [path for path in files if int(path.stem.split("_")[1]) in wanted]
    reorder_ids = {int(value) for value in args.icp_reorder_objects.split(",") if value}
    noise_levels = [float(value) for value in args.noise_multipliers.split(",") if value]
    rng = np.random.default_rng(args.seed)
    rows, object_records = [], []

    for mesh_path in files:
        object_id = int(mesh_path.stem.split("_")[1])
        started = time.perf_counter()
        print(f"Object {object_id:02d}: {mesh_path.name}", flush=True)
        try:
            vertices, faces = load_mesh(str(mesh_path))
            secret = f"real-mesh-owner-{args.seed}-object-{object_id:02d}"
            spectral_started = time.perf_counter()
            marked, metadata = embed_watermark(
                vertices, faces, secret,
                num_coefficients=args.coefficients,
                safety_divisor=args.safety_divisor,
                mass_scheme=args.mass_scheme,
            )
            spectral_seconds = time.perf_counter() - spectral_started

            owner_keyfile = out / f"object_{object_id:02d}_owner.dna.npz"
            save_dna_keyfile(str(owner_keyfile), metadata, args.password)
            wrong_metadata = copy.deepcopy(metadata)
            wrong_metadata["payload"] = generate_watermark_payload(
                f"wrong-owner-{args.seed}-{object_id:02d}", args.coefficients
            )
            wrong_keyfile = out / f"object_{object_id:02d}_wrong.dna.npz"
            save_dna_keyfile(str(wrong_keyfile), wrong_metadata, args.password)

            record = {
                "object": object_id,
                "vertices": len(vertices),
                "faces": len(faces),
                "coefficients": args.coefficients,
                "mass_scheme": args.mass_scheme,
                "keyfile_format_version": 3 if args.mass_scheme == "consistent" else 2,
                "spectral_seconds": spectral_seconds,
                "source_sha256": hashlib.sha256(mesh_path.read_bytes()).hexdigest(),
            }
            if not args.embed_only:
                variants = [
                    ("exact", "positive", marked, faces, owner_keyfile),
                    ("rigid_uniform_scale", "positive",
                     rigid_uniform_transform(marked), faces, owner_keyfile),
                    ("unmarked", "negative", vertices, faces, owner_keyfile),
                ]
                if object_id in reorder_ids:
                    permutation = rng.permutation(len(vertices))
                    inverse = np.empty_like(permutation)
                    inverse[permutation] = np.arange(len(vertices))
                    variants.append(("vertex_reordered", "positive",
                                     marked[permutation], inverse[faces], owner_keyfile))
                for multiplier in noise_levels:
                    label = "stress" if multiplier > 1.0 else "positive"
                    for repeat_index in range(args.noise_repeats):
                        noisy = marked + rng.normal(
                            0.0, multiplier * metadata["displacement_scale"], marked.shape
                        )
                        suffix = "" if repeat_index == 0 else f"_repeat_{repeat_index + 1:02d}"
                        variants.append((f"noise_{multiplier:g}x{suffix}", label,
                                         noisy, faces, owner_keyfile))
                variants.append(("wrong_key", "negative", marked, faces, wrong_keyfile))

                for name, label, mesh_vertices, mesh_faces, keyfile in variants:
                    row = audit_variant(
                        object_id, name, label, mesh_vertices, mesh_faces,
                        keyfile, args.password, workdir, args.threshold
                    )
                    rows.append(row)
                    write_progress(out, rows)
                    print(f"  {name}: {row['verdict']} "
                          f"(r={row['correlation']:.4f})", flush=True)

            record["total_seconds"] = time.perf_counter() - started
            object_records.append(record)
        except Exception as exc:
            object_records.append({
                "object": object_id,
                "error": repr(exc),
                "traceback": traceback.format_exc(),
                "total_seconds": time.perf_counter() - started,
            })
            print(f"  FAILED: {exc}", flush=True)

        (out / "real-mesh-objects.json").write_text(
            json.dumps(object_records, indent=2)
        )

    positives = [row for row in rows if row["label"] == "positive"]
    negatives = [row for row in rows if row["label"] == "negative"]
    stress = [row for row in rows if row["label"] == "stress"]
    summary = {
        "benchmark_type": "real uploaded OBJ end-to-end engineering pilot",
        "warning": (
            "Not archaeological provenance validation. The physical identity, "
            "independence, and source provenance of the input meshes are unverified."
        ),
        "threshold": args.threshold,
        "mass_scheme": args.mass_scheme,
        "keyfile_format_version": 3 if args.mass_scheme == "consistent" else 2,
        "seed": args.seed,
        "noise_repeats_per_amplitude": args.noise_repeats,
        "objects_attempted": len(files),
        "objects_embedded": sum("error" not in item for item in object_records),
        "object_errors": [item for item in object_records if "error" in item],
        "positive_trials": len(positives),
        "negative_trials": len(negatives),
        "stress_trials": len(stress),
        "false_rejects": sum(not row["accepted"] for row in positives),
        "false_accepts": sum(row["accepted"] for row in negatives),
        "per_object": object_records,
        "cases": rows,
    }
    (out / "real-mesh-results.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps({key: value for key, value in summary.items()
                      if key not in ("cases", "per_object")}, indent=2))


if __name__ == "__main__":
    main()
