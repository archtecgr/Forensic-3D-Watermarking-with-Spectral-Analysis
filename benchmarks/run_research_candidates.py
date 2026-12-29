"""Unified real-mesh benchmark for research watermark candidates A, B and C.

This runner is deliberately separate from production audit code. It compares
candidate embedding/detection on the same input meshes and transformations.
The 0.70 value is an exploratory fixed comparator, not a calibrated threshold
for candidates B or C.

Expected input names: object_01.obj ... object_11.obj.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
try:
    import resource
except ImportError:  # Windows has no resource module.
    resource = None
import sys
import time
import traceback
from pathlib import Path

import numpy as np
import trimesh

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from mesh_io import load_mesh
from spectral_engine import compute_average_edge_length
from benchmarks.geometry_fidelity import measure_geometric_fidelity
from research.topology_resilient.intrinsic_field import (
    embed_intrinsic_field,
    detect_intrinsic_field,
)
from research.topology_resilient.local_patch import (
    embed_local_patch_signature,
    detect_local_patch_signature,
)
from research.topology_resilient.hybrid_watermark import (
    embed_hybrid_watermark,
    detect_hybrid_watermark,
)

THRESHOLD = 0.70
METHODS = ("A", "B", "C")


def _rss_high_water_mib() -> float | None:
    # Linux reports KiB; macOS reports bytes. This is process-wide high-water
    # memory, not a per-case allocation measurement. Windows has no resource
    # module in the standard library, so memory is explicitly unavailable there.
    if resource is None:
        return None
    value = float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    if sys.platform == "darwin":
        value /= 1024.0 * 1024.0
    else:
        value /= 1024.0
    return value


def _mesh(vertices, faces):
    result = trimesh.Trimesh(
        vertices=np.asarray(vertices, dtype=np.float64),
        faces=np.asarray(faces, dtype=np.int64),
        process=False,
    )
    result.update_faces(result.nondegenerate_faces())
    result.update_faces(result.unique_faces())
    result.remove_unreferenced_vertices()
    if len(result.faces) == 0:
        raise ValueError("Transformation produced an empty mesh.")
    return np.asarray(result.vertices), np.asarray(result.faces, dtype=np.int64)


def _cluster_decimate(vertices, faces, reduction):
    target = max(4, int(len(vertices) * (1.0 - reduction)))
    lower = vertices.min(axis=0)
    extent = max(float(np.ptp(vertices, axis=0).max()), 1e-12)
    bins = max(2, round(target ** (1.0 / 3.0)))
    best = None
    for _ in range(32):
        _, inverse = np.unique(
            np.floor((vertices - lower) / (extent / bins)).astype(np.int64),
            axis=0,
            return_inverse=True,
        )
        counts = np.bincount(inverse)
        new_vertices = np.zeros((len(counts), 3), dtype=np.float64)
        np.add.at(new_vertices, inverse, vertices)
        new_vertices /= counts[:, None]
        new_faces = inverse[faces]
        valid = (
            (new_faces[:, 0] != new_faces[:, 1])
            & (new_faces[:, 1] != new_faces[:, 2])
            & (new_faces[:, 0] != new_faces[:, 2])
        )
        new_faces = new_faces[valid]
        if len(new_faces) == 0:
            bins = max(2, bins + 1)
            continue
        _, keep = np.unique(np.sort(new_faces, axis=1), axis=0, return_index=True)
        new_faces = new_faces[np.sort(keep)]
        best = (new_vertices, new_faces)
        if abs(len(new_vertices) - target) / target < 0.12:
            break
        bins = max(2, int(bins * (0.88 if len(new_vertices) > target else 1.08)))
    if best is None:
        raise ValueError("Vertex clustering removed all faces.")
    return _mesh(*best)


def _transformation_manifest(noise_repeats):
    cases = [
        ("linear_subdivision", "topology"),
        ("cluster_decimation_25pct", "topology"),
        ("cluster_decimation_50pct", "topology"),
        ("cluster_decimation_70pct", "topology"),
        ("taubin_smoothing_5", "geometry"),
        ("taubin_smoothing_20", "geometry"),
    ]
    for sigma in (0.001, 0.002, 0.005):
        for repeat in range(noise_repeats):
            cases.append((
                f"gaussian_noise_{sigma:g}_edge_trial_{repeat + 1:02d}",
                "noise",
            ))
    return cases


def _transform_cases(vertices, faces, seed, noise_repeats):
    source = trimesh.Trimesh(vertices=vertices, faces=faces, process=False)

    subdivided_v, subdivided_f = trimesh.remesh.subdivide(vertices, faces)
    yield "linear_subdivision", subdivided_v, subdivided_f, "topology"

    for reduction in (0.25, 0.50, 0.70):
        vv, ff = _cluster_decimate(vertices, faces, reduction)
        yield f"cluster_decimation_{int(reduction * 100)}pct", vv, ff, "topology"

    for iterations in (5, 20):
        smoothed = source.copy()
        trimesh.smoothing.filter_taubin(
            smoothed, lamb=0.5, nu=0.53, iterations=iterations
        )
        vv, ff = _mesh(smoothed.vertices, smoothed.faces)
        yield f"taubin_smoothing_{iterations}", vv, ff, "geometry"

    edges = source.edges_unique
    mean_edge = float(
        np.mean(np.linalg.norm(vertices[edges[:, 0]] - vertices[edges[:, 1]], axis=1))
    )
    for sigma in (0.001, 0.002, 0.005):
        for repeat in range(noise_repeats):
            rng = np.random.default_rng(seed + repeat + int(sigma * 1e6))
            vv = vertices + rng.normal(0.0, sigma * mean_edge, vertices.shape)
            yield (
                f"gaussian_noise_{sigma:g}_edge_trial_{repeat + 1:02d}",
                vv,
                faces,
                "noise",
            )


def _embed(method, vertices, faces, key, safety_divisor=1000.0):
    started = time.perf_counter()
    if method == "A":
        marked, metadata = embed_intrinsic_field(vertices, faces, key, safety_divisor=safety_divisor)
    elif method == "B":
        marked, metadata = embed_local_patch_signature(vertices, faces, key, safety_divisor=safety_divisor)
    elif method == "C":
        marked, metadata = embed_hybrid_watermark(vertices, faces, key, safety_divisor=safety_divisor)
    else:
        raise ValueError(f"Unknown candidate: {method}")
    return marked, metadata, time.perf_counter() - started


def _detect(method, vertices, faces, metadata, key, case_name):
    if method == "A":
        return detect_intrinsic_field(
            vertices, faces, metadata, key, correlation_threshold=THRESHOLD,
            register=(case_name == "rigid_uniform_scale"),
        )
    if method == "B":
        return detect_local_patch_signature(
            vertices, faces, metadata, key, correlation_threshold=THRESHOLD
        )
    return detect_hybrid_watermark(
        vertices, faces, metadata, key, correlation_threshold=THRESHOLD
    )


def _score_fields(method, result):
    if method == "C":
        return {
            "correlation": result.get("combined_correlation"),
            "spectral_correlation": result.get("spectral_correlation"),
            "patch_correlation": result.get("patch_correlation"),
            "threshold_comparable": False,
        }
    return {
        "correlation": result.get("correlation"),
        "spectral_correlation": None,
        "patch_correlation": None,
        "threshold_comparable": method == "A",
    }


def _distortion(reference, candidate, reference_faces, candidate_faces=None,
                sample_count=4000, seed=20261229):
    reference = np.asarray(reference, dtype=np.float64)
    candidate = np.asarray(candidate, dtype=np.float64)
    candidate_faces = (
        np.asarray(reference_faces, dtype=np.int64)
        if candidate_faces is None else np.asarray(candidate_faces, dtype=np.int64)
    )
    mean_edge = compute_average_edge_length(reference, reference_faces)
    result = {
        "rms_vertex_displacement": None,
        "peak_vertex_displacement": None,
        "rms_over_mean_edge": None,
        "peak_over_mean_edge": None,
    }
    same_indexed_topology = (
        reference.shape == candidate.shape
        and np.asarray(reference_faces).shape == candidate_faces.shape
        and np.array_equal(reference_faces, candidate_faces)
    )
    if same_indexed_topology:
        displacement = np.linalg.norm(candidate - reference, axis=1)
        result.update({
            "rms_vertex_displacement": float(np.sqrt(np.mean(displacement ** 2))),
            "peak_vertex_displacement": float(np.max(displacement)),
            "rms_over_mean_edge": float(np.sqrt(np.mean(displacement ** 2)) / mean_edge),
            "peak_over_mean_edge": float(np.max(displacement) / mean_edge),
        })
    result.update(measure_geometric_fidelity(
        reference, reference_faces, candidate, candidate_faces,
        sample_count=sample_count, seed=seed,
    ))
    return result


_DISTORTION_FIELDS = (
    "rms_vertex_displacement", "peak_vertex_displacement",
    "rms_over_mean_edge", "peak_over_mean_edge",
    "geometry_metric_sample_count", "geometry_metric_seed",
    "geometry_reference_mean_edge_length", "geometry_same_indexed_topology",
    "rms_normal_displacement", "max_abs_normal_displacement",
    "rms_normal_displacement_over_mean_edge",
    "max_abs_normal_displacement_over_mean_edge",
    "normal_displacement_valid_vertex_count",
    "reference_to_candidate_surface_distance_rms",
    "reference_to_candidate_surface_distance_p95",
    "reference_to_candidate_surface_distance_max",
    "reference_to_candidate_surface_distance_rms_over_mean_edge",
    "reference_to_candidate_surface_distance_p95_over_mean_edge",
    "reference_to_candidate_surface_distance_max_over_mean_edge",
    "candidate_to_reference_surface_distance_rms",
    "candidate_to_reference_surface_distance_p95",
    "candidate_to_reference_surface_distance_max",
    "candidate_to_reference_surface_distance_rms_over_mean_edge",
    "candidate_to_reference_surface_distance_p95_over_mean_edge",
    "candidate_to_reference_surface_distance_max_over_mean_edge",
    "symmetric_surface_distance_rms", "symmetric_surface_distance_p95",
    "symmetric_surface_distance_max",
    "symmetric_surface_distance_rms_over_mean_edge",
    "symmetric_surface_distance_p95_over_mean_edge",
    "symmetric_surface_distance_max_over_mean_edge",
    "normal_deviation_median_degrees", "normal_deviation_p95_degrees",
    "surface_area_relative_change", "volume_relative_change",
    "volume_metric_available", "reference_mesh_validity",
    "candidate_mesh_validity",
)



def _empty_distortion():
    fields = _DISTORTION_FIELDS
    values = {field: None for field in fields}
    values.update({f"embedding_{field}": None for field in fields})
    return values


def _combined_distortion(source_v, source_f, marked_v, candidate_v, candidate_f,
                         sample_count=4000, seed=20261229):
    # Transformation distortion is measured relative to the embedded mesh;
    # embedding distortion is measured independently relative to the source.
    result = _distortion(
        marked_v, candidate_v, source_f, candidate_f,
        sample_count=sample_count, seed=seed,
    )
    embedding = _distortion(
        source_v, marked_v, source_f, source_f,
        sample_count=sample_count, seed=seed,
    )
    result.update({f"embedding_{key}": value for key, value in embedding.items()})
    return result


def _row(object_id, method, case, category, verdict, result, embed_seconds,
         detect_seconds, source_v, source_f, candidate_v, candidate_f,
         distortion, error=None):
    scores = _score_fields(method, result or {})
    distortion = {**_empty_distortion(), **(distortion or {})}
    return {
        "object_id": object_id,
        "candidate": method,
        "case": case,
        "category": category,
        "verdict": verdict,
        "correlation": scores["correlation"],
        "spectral_correlation": scores["spectral_correlation"],
        "patch_correlation": scores["patch_correlation"],
        "threshold": THRESHOLD,
        "threshold_comparable": scores["threshold_comparable"],
        "key_hash_matches": (result or {}).get("key_hash_matches"),
        "registration_residual": (result or {}).get("registration_residual"),
        "registration_scale_ratio": (result or {}).get("registration_scale_ratio"),
        "registration_hypotheses_scored": (result or {}).get("registration_hypotheses_scored"),
        "valid_correspondences": (result or {}).get("valid_correspondences"),
        "median_projection_distance": (result or {}).get("median_projection_distance"),
        "p95_projection_distance": (result or {}).get("p95_projection_distance"),
        "source_vertices": source_v,
        "source_faces": source_f,
        "candidate_vertices": candidate_v,
        "candidate_faces": candidate_f,
        "embed_seconds": embed_seconds,
        "detect_seconds": detect_seconds,
        "process_peak_rss_mib": _rss_high_water_mib(),
        **distortion,
        "reason": (result or {}).get("reason"),
        "error": error,
    }


def _evaluate(object_id, method, case, category, candidate_v, candidate_f,
              metadata, key, source_v, source_f, marked_v, embed_seconds):
    # Full exact surface queries on large transformed meshes can become
    # prohibitively expensive. Keep exact/negative controls on every object,
    # but restrict expensive transformation scoring to <=25k-vertex sources.
    # This is an explicit compute-budget boundary, not a negative result.
    if len(source_v) > 25000 and category in ("topology", "geometry", "noise"):
        result = {
            "verdict": "INCONCLUSIVE",
            "reason": (
                "Transformation scoring is limited to source meshes with "
                "25,000 vertices or fewer in this benchmark to bound exact "
                "surface-query cost."
            ),
        }
        return _row(
            object_id, method, case, category, "INCONCLUSIVE", result,
            embed_seconds, 0.0, len(source_v), len(source_f),
            len(candidate_v), len(candidate_f),
            _combined_distortion(source_v, source_f, marked_v, candidate_v, candidate_f),
        )

    # Candidate C deliberately reports INCONCLUSIVE for changed indexed
    # topology. Do not reinterpret that unsupported condition as a failure.
    if method == "C" and (
        candidate_v.shape != source_v.shape
        or candidate_f.shape != source_f.shape
        or not np.array_equal(candidate_f, source_f)
    ):
        result = {
            "verdict": "INCONCLUSIVE",
            "reason": "Candidate C currently requires unchanged indexed topology.",
        }
        return _row(
            object_id, method, case, category, "INCONCLUSIVE", result,
            embed_seconds, 0.0, len(source_v), len(source_f),
            len(candidate_v), len(candidate_f),
            _combined_distortion(source_v, source_f, marked_v, candidate_v, candidate_f),
        )

    started = time.perf_counter()
    result = _detect(method, candidate_v, candidate_f, metadata, key, case)
    elapsed = time.perf_counter() - started
    return _row(
        object_id, method, case, category, result.get("verdict"), result,
        embed_seconds, elapsed, len(source_v), len(source_f),
        len(candidate_v), len(candidate_f),
        _combined_distortion(source_v, source_f, marked_v, candidate_v, candidate_f),
    )


def run(input_dir, output_dir, object_ids, noise_repeats, seed, methods=METHODS, safety_divisor=1000.0):
    input_dir = Path(input_dir)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    summaries = []

    for object_id in object_ids:
        source_path = input_dir / f"object_{object_id:02d}.obj"
        object_started = time.perf_counter()
        try:
            vertices, faces = load_mesh(str(source_path))
            source_v = np.asarray(vertices, dtype=np.float64)
            source_f = np.asarray(faces, dtype=np.int64)
            object_rows = []
            key = f"topology-resilient-research-{seed}-object-{object_id:02d}"
            transformations = None

            for method in methods:
                if method == "C" and len(source_v) > 25000:
                    object_rows.append(_row(
                        object_id, method, "embedding", "setup", "INCONCLUSIVE",
                        {"reason": (
                            "Candidate C spectral eigensolver is limited to "
                            "25,000 vertices in this benchmark to bound sparse "
                            "eigensolver cost."
                        )},
                        0.0, 0.0, len(source_v), len(source_f),
                        len(source_v), len(source_f),
                        _distortion(source_v, source_v, source_f),
                    ))
                    continue
                try:
                    marked_v, metadata, embed_seconds = _embed(
                        method, source_v, source_f, key, safety_divisor=safety_divisor
                    )
                    if transformations is None:
                        if len(source_v) > 25000:
                            transformations = [
                                (case, None, None, category)
                                for case, category in _transformation_manifest(noise_repeats)
                            ]
                        else:
                            transformations = list(
                                _transform_cases(marked_v, source_f, seed + object_id, noise_repeats)
                            )
                    baseline = _evaluate(
                        object_id, method, "exact_marked", "positive",
                        marked_v, source_f, metadata, key,
                        source_v, source_f, marked_v, embed_seconds,
                    )
                    object_rows.append(baseline)

                    unmarked = _evaluate(
                        object_id, method, "unmarked_original", "negative",
                        source_v, source_f, metadata, key,
                        source_v, source_f, marked_v, embed_seconds,
                    )
                    object_rows.append(unmarked)

                    wrong_key = f"independent-wrong-key-{seed}-{object_id}-{method}"
                    wrong = _evaluate(
                        object_id, method, "wrong_key", "negative",
                        marked_v, source_f, metadata, wrong_key,
                        source_v, source_f, marked_v, embed_seconds,
                    )
                    object_rows.append(wrong)

                    # Rigid pose and uniform scale are registered only by A.
                    if method == "A" and object_id == 3 and len(source_v) <= 25000:
                        angle = 0.41
                        rotation = np.array([
                            [math.cos(angle), -math.sin(angle), 0.0],
                            [math.sin(angle), math.cos(angle), 0.0],
                            [0.0, 0.0, 1.0],
                        ])
                        rigid = marked_v @ rotation.T * 1.35 + np.array([1.2, -0.7, 0.4])
                        rigid_row = _evaluate(
                            object_id, method, "rigid_uniform_scale", "pose",
                            rigid, source_f, metadata, key,
                            source_v, source_f, marked_v, embed_seconds,
                        )
                        for metric in (
                            "rms_vertex_displacement", "peak_vertex_displacement",
                            "rms_over_mean_edge", "peak_over_mean_edge",
                            "rms_normal_displacement", "max_abs_normal_displacement",
                            "rms_normal_displacement_over_mean_edge",
                            "max_abs_normal_displacement_over_mean_edge",
                            "symmetric_surface_distance_rms",
                            "symmetric_surface_distance_p95",
                            "symmetric_surface_distance_rms_over_mean_edge",
                            "symmetric_surface_distance_p95_over_mean_edge",
                            "normal_deviation_median_degrees",
                            "normal_deviation_p95_degrees",
                            "surface_area_relative_change", "volume_relative_change",
                        ):
                            rigid_row[metric] = None
                        object_rows.append(rigid_row)
                    else:
                        reason = (
                            "Candidate A registration is run only on Object 03 in this benchmark "
                            "because larger or additional ICP hypotheses exceed the current compute budget."
                            if method == "A"
                            else "Registration is not implemented for this candidate."
                        )
                        object_rows.append(_row(
                            object_id, method, "rigid_uniform_scale", "pose",
                            "INCONCLUSIVE",
                            {"reason": reason},
                            embed_seconds, 0.0, len(source_v), len(source_f),
                            len(marked_v), len(source_f),
                            _distortion(marked_v, marked_v, source_f),
                        ))

                    for case, candidate_v, candidate_f, category in (transformations or []):
                        if candidate_v is None:
                            row = _row(
                                object_id, method, case, category, "INCONCLUSIVE",
                                {"reason": (
                                    "Transformation was not generated because the "
                                    "source mesh exceeds the 25,000-vertex compute budget."
                                )},
                                embed_seconds, 0.0, len(source_v), len(source_f),
                                None, None,
                                _empty_distortion(),
                            )
                            object_rows.append(row)
                            continue
                        try:
                            row = _evaluate(
                                object_id, method, case, category,
                                candidate_v, candidate_f, metadata, key,
                                source_v, source_f, marked_v, embed_seconds,
                            )
                        except Exception as exc:
                            row = _row(
                                object_id, method, case, category, "ERROR",
                                None, embed_seconds, 0.0,
                                len(source_v), len(source_f),
                                len(candidate_v), len(candidate_f),
                                _distortion(marked_v, candidate_v, source_f),
                                error=f"{type(exc).__name__}: {exc}",
                            )
                        object_rows.append(row)
                except Exception as exc:
                    disconnected = "one connected component" in str(exc)
                    object_rows.append(_row(
                        object_id, method, "embedding", "setup",
                        "INCONCLUSIVE" if disconnected else "ERROR",
                        {"reason": str(exc)} if disconnected else None,
                        0.0, 0.0, len(source_v), len(source_f),
                        len(source_v), len(source_f),
                        _distortion(source_v, source_v, source_f),
                        error=None if disconnected else f"{type(exc).__name__}: {exc}",
                    ))

            for row in object_rows:
                row["safety_divisor"] = safety_divisor
            rows.extend(object_rows)
            summaries.append({
                "object_id": object_id,
                "source": source_path.name,
                "vertices": len(source_v),
                "faces": len(source_f),
                "cases": len(object_rows),
                "errors": sum(row["verdict"] == "ERROR" for row in object_rows),
                "elapsed_seconds": time.perf_counter() - object_started,
                "status": "completed",
            })
        except Exception as exc:
            summaries.append({
                "object_id": object_id,
                "source": source_path.name,
                "status": "error",
                "error": f"{type(exc).__name__}: {exc}",
            })

        _write_outputs(output_dir, rows, summaries, methods, safety_divisor)
        print(f"Object {object_id:02d}: {summaries[-1]['status']}", flush=True)

    _write_outputs(output_dir, rows, summaries, methods, safety_divisor)
    return rows, summaries


def _write_outputs(output_dir, rows, summaries, methods=METHODS, safety_divisor=1000.0):
    if rows:
        with (output_dir / "candidate-benchmark.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    summary = {
        "benchmark": "topology_resilient_candidates_A_B_C",
        "threshold": THRESHOLD,
        "threshold_note": (
            "0.70 is an exploratory comparator. Candidate B and C scores are "
            "not calibrated against the production detector."
        ),
        "methods": list(methods),
        "safety_divisor": safety_divisor,
        "rows": len(rows),
        "completed_objects": sum(item["status"] == "completed" for item in summaries),
        "failed_objects": sum(item["status"] == "error" for item in summaries),
        "summaries": summaries,
        "counts_by_candidate": {
            method: {
                verdict: sum(
                    row["candidate"] == method and row["verdict"] == verdict
                    for row in rows
                )
                for verdict in ("MATCH", "NO MATCH", "INCONCLUSIVE", "ERROR")
            }
            for method in methods
        },
        "evaluation_metrics": {
            method: {
                "exact_positive_cases": sum(
                    row["candidate"] == method and row["case"] == "exact_marked"
                    for row in rows
                ),
                "exact_positive_false_rejects": sum(
                    row["candidate"] == method and row["case"] == "exact_marked"
                    and row["verdict"] == "NO MATCH"
                    for row in rows
                ),
                "negative_control_cases": sum(
                    row["candidate"] == method and row["category"] == "negative"
                    for row in rows
                ),
                "negative_control_false_accepts": sum(
                    row["candidate"] == method and row["category"] == "negative"
                    and row["verdict"] == "MATCH"
                    for row in rows
                ),
                "transformed_cases": sum(
                    row["candidate"] == method and row["category"] in
                    ("topology", "geometry", "noise", "pose")
                    for row in rows
                ),
                "transformed_matches": sum(
                    row["candidate"] == method and row["category"] in
                    ("topology", "geometry", "noise", "pose")
                    and row["verdict"] == "MATCH"
                    for row in rows
                ),
                "transformed_inconclusive": sum(
                    row["candidate"] == method and row["category"] in
                    ("topology", "geometry", "noise", "pose")
                    and row["verdict"] == "INCONCLUSIVE"
                    for row in rows
                ),
            }
            for method in methods
        },
        "rows_data": rows,
    }
    (output_dir / "candidate-benchmark.json").write_text(
        json.dumps(summary, indent=2, allow_nan=False), encoding="utf-8"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", required=True, help="Directory containing object_01.obj ... object_11.obj")
    parser.add_argument("--out", required=True, help="Output directory for CSV and JSON")
    parser.add_argument("--objects", default="1,2,3,4,5,6,7,8,9,10,11")
    parser.add_argument("--noise-repeats", type=int, default=20)
    parser.add_argument("--seed", type=int, default=20261229)
    parser.add_argument("--safety-divisor", type=float, default=1000.0,
                        help="Watermark amplitude divisor; lower values embed a stronger signal.")
    parser.add_argument(
        "--methods", default="A,B,C",
        help="Comma-separated candidates. Run one candidate per process to limit native allocator accumulation.",
    )
    args = parser.parse_args()
    if not math.isfinite(args.safety_divisor) or args.safety_divisor < 1.0:
        parser.error("--safety-divisor must be finite and at least 1")
    if args.noise_repeats < 1 or args.noise_repeats > 100:
        parser.error("--noise-repeats must be between 1 and 100")
    object_ids = [int(value) for value in args.objects.split(",") if value.strip()]
    if not object_ids or any(value < 1 or value > 11 for value in object_ids):
        parser.error("--objects must contain IDs between 1 and 11")
    methods = [value.strip().upper() for value in args.methods.split(",") if value.strip()]
    if not methods or any(value not in METHODS for value in methods) or len(set(methods)) != len(methods):
        parser.error("--methods must contain unique values from A,B,C")
    rows, summaries = run(
        args.input_dir, args.out, object_ids, args.noise_repeats, args.seed, methods,
        safety_divisor=args.safety_divisor,
    )
    print(json.dumps({
        "rows": len(rows),
        "completed_objects": sum(item["status"] == "completed" for item in summaries),
        "failed_objects": sum(item["status"] == "error" for item in summaries),
        "methods": methods,
        "safety_divisor": args.safety_divisor,
        "output": str(Path(args.out).resolve()),
    }, indent=2))
    if not rows or all(item["status"] == "error" for item in summaries):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
