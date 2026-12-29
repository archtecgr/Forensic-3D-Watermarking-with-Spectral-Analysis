"""Research-only geometric-fidelity metrics for triangle meshes.

Surface integrals use deterministic area-weighted samples. Each sample is
projected to the exact closest triangle using TriangleSurfaceIndex, so the
reported surface distances are Monte-Carlo estimates, not exact continuous
Hausdorff distances. Directional distances are kept separate to expose
one-sided coverage loss (for example, cropping). No mesh repair is performed.
"""
from __future__ import annotations

import numpy as np
import trimesh
from surface_correspondence import TriangleSurfaceIndex


def _as_mesh(vertices, faces):
    vertices = np.asarray(vertices, dtype=np.float64)
    faces = np.asarray(faces, dtype=np.int64)
    if vertices.ndim != 2 or vertices.shape[1] != 3 or not np.isfinite(vertices).all():
        raise ValueError("vertices must be a finite (n, 3) array")
    if faces.ndim != 2 or faces.shape[1] != 3:
        raise ValueError("faces must be an (m, 3) array")
    if len(faces) == 0 or faces.min() < 0 or faces.max() >= len(vertices):
        raise ValueError("faces must be non-empty and index valid vertices")
    return trimesh.Trimesh(vertices=vertices, faces=faces, process=False)


def _mean_edge_length(mesh):
    edges = mesh.edges_unique
    if len(edges) == 0:
        return 0.0
    lengths = np.linalg.norm(
        mesh.vertices[edges[:, 0]] - mesh.vertices[edges[:, 1]], axis=1
    )
    return float(np.mean(lengths))


def _surface_samples(mesh, count, seed):
    # trimesh's sampler selects faces proportional to triangle area.
    points, face_indices = trimesh.sample.sample_surface(
        mesh, count, seed=int(seed)
    )
    return np.asarray(points, dtype=np.float64), np.asarray(face_indices, dtype=np.int64)


def _distance_summary(values, prefix, scale):
    values = np.asarray(values, dtype=np.float64)
    rms = float(np.sqrt(np.mean(values ** 2)))
    p95 = float(np.percentile(values, 95))
    maximum = float(np.max(values))
    return {
        f"{prefix}_rms": rms,
        f"{prefix}_p95": p95,
        f"{prefix}_max": maximum,
        f"{prefix}_rms_over_mean_edge": rms / scale,
        f"{prefix}_p95_over_mean_edge": p95 / scale,
        f"{prefix}_max_over_mean_edge": maximum / scale,
    }


def _validity(mesh):
    referenced = np.zeros(len(mesh.vertices), dtype=bool)
    referenced[np.unique(mesh.faces)] = True
    face_areas = np.asarray(mesh.area_faces, dtype=np.float64)
    degenerate = int(np.count_nonzero(
        (~np.isfinite(face_areas)) | (face_areas <= np.finfo(float).eps)
    ))
    try:
        components = len(mesh.split(only_watertight=False))
    except Exception:
        components = None
    return {
        "watertight": bool(mesh.is_watertight),
        "winding_consistent": bool(mesh.is_winding_consistent),
        "degenerate_face_count": degenerate,
        "unreferenced_vertex_count": int(np.count_nonzero(~referenced)),
        "connected_component_count": components,
    }


def measure_geometric_fidelity(
    reference_vertices,
    reference_faces,
    candidate_vertices,
    candidate_faces,
    *,
    sample_count=4000,
    seed=20261229,
):
    """Compare two surfaces and return JSON-safe geometry metrics.

    Correspondence metrics are populated only when vertex arrays and indexed
    faces are identical. Surface metrics work across different tessellations.
    Distances are normalized by the reference mean edge length. Directional
    metrics measure reference-to-candidate and candidate-to-reference coverage
    independently; the symmetric metrics summarize both sample sets together.
    """
    if not isinstance(sample_count, int) or sample_count < 100:
        raise ValueError("sample_count must be an integer >= 100")
    reference = _as_mesh(reference_vertices, reference_faces)
    candidate = _as_mesh(candidate_vertices, candidate_faces)
    scale = _mean_edge_length(reference)
    if not np.isfinite(scale) or scale <= np.finfo(float).tiny:
        raise ValueError("reference mesh has no usable mean edge length")

    same_indexed_topology = (
        reference.vertices.shape == candidate.vertices.shape
        and reference.faces.shape == candidate.faces.shape
        and np.array_equal(reference.faces, candidate.faces)
    )
    result = {
        "geometry_metric_sample_count": int(sample_count),
        "geometry_metric_seed": int(seed),
        "geometry_reference_mean_edge_length": scale,
        "geometry_same_indexed_topology": bool(same_indexed_topology),
        "rms_normal_displacement": None,
        "max_abs_normal_displacement": None,
        "rms_normal_displacement_over_mean_edge": None,
        "max_abs_normal_displacement_over_mean_edge": None,
    }

    if same_indexed_topology:
        delta = candidate.vertices - reference.vertices
        normals = np.asarray(reference.vertex_normals, dtype=np.float64)
        normal_lengths = np.linalg.norm(normals, axis=1)
        valid = normal_lengths > np.finfo(float).eps
        normals = normals.copy()
        normals[valid] /= normal_lengths[valid, None]
        signed = np.einsum("ij,ij->i", delta[valid], normals[valid])
        if len(signed):
            rms_normal = float(np.sqrt(np.mean(signed ** 2)))
            peak_normal = float(np.max(np.abs(signed)))
            result.update({
                "rms_normal_displacement": rms_normal,
                "max_abs_normal_displacement": peak_normal,
                "rms_normal_displacement_over_mean_edge": rms_normal / scale,
                "max_abs_normal_displacement_over_mean_edge": peak_normal / scale,
                "normal_displacement_valid_vertex_count": int(len(signed)),
            })

    ref_points, ref_face_ids = _surface_samples(reference, sample_count, seed)
    cand_points, cand_face_ids = _surface_samples(candidate, sample_count, seed + 1)
    # Exact closest-point-to-triangle queries use the repository's spatial
    # triangle index; only the surface integral is Monte-Carlo sampled.
    candidate_surface = TriangleSurfaceIndex(candidate.vertices, candidate.faces)
    reference_surface = TriangleSurfaceIndex(reference.vertices, reference.faces)
    _, ref_to_cand_distance, ref_to_cand_face, _ = candidate_surface.query(ref_points)
    _, cand_to_ref_distance, cand_to_ref_face, _ = reference_surface.query(cand_points)

    result.update(_distance_summary(
        ref_to_cand_distance, "reference_to_candidate_surface_distance", scale
    ))
    result.update(_distance_summary(
        cand_to_ref_distance, "candidate_to_reference_surface_distance", scale
    ))
    both_distances = np.concatenate((ref_to_cand_distance, cand_to_ref_distance))
    result.update(_distance_summary(
        both_distances, "symmetric_surface_distance", scale
    ))

    # Compare normals of the exact closest triangles in both directions.
    ref_normals = np.asarray(reference.face_normals[ref_face_ids], dtype=np.float64)
    cand_normals = np.asarray(candidate.face_normals[cand_face_ids], dtype=np.float64)
    paired_ref = candidate.face_normals[ref_to_cand_face]
    paired_cand = reference.face_normals[cand_to_ref_face]
    dots = np.concatenate((
        np.einsum("ij,ij->i", ref_normals, paired_ref),
        np.einsum("ij,ij->i", cand_normals, paired_cand),
    ))
    dots = np.clip(dots, -1.0, 1.0)
    angles = np.degrees(np.arccos(dots))
    result.update({
        "normal_deviation_median_degrees": float(np.median(angles)),
        "normal_deviation_p95_degrees": float(np.percentile(angles, 95)),
    })

    reference_area = float(reference.area)
    candidate_area = float(candidate.area)
    result["surface_area_relative_change"] = (
        (candidate_area - reference_area) / reference_area
        if reference_area > np.finfo(float).tiny else None
    )

    ref_validity = _validity(reference)
    cand_validity = _validity(candidate)
    result.update({
        "reference_mesh_validity": ref_validity,
        "candidate_mesh_validity": cand_validity,
    })
    volume_available = (
        ref_validity["watertight"] and cand_validity["watertight"]
        and ref_validity["winding_consistent"]
        and cand_validity["winding_consistent"]
    )
    if volume_available:
        ref_volume = abs(float(reference.volume))
        cand_volume = abs(float(candidate.volume))
        result["volume_relative_change"] = (
            (cand_volume - ref_volume) / ref_volume
            if ref_volume > np.finfo(float).tiny else None
        )
    else:
        result["volume_relative_change"] = None
    result["volume_metric_available"] = bool(volume_available)
    return result
