"""Research-only geometric-fidelity metrics for triangle meshes.

Surface distances are estimated with deterministic area-weighted samples and
nearest-neighbour queries. They are sampling estimates, not exact Hausdorff
distances. No mesh repair is performed.
"""
from __future__ import annotations

import numpy as np
import trimesh
from scipy.spatial import cKDTree


def _as_mesh(vertices, faces):
    vertices = np.asarray(vertices, dtype=np.float64)
    faces = np.asarray(faces, dtype=np.int64)
    if vertices.ndim != 2 or vertices.shape[1] != 3 or not np.isfinite(vertices).all():
        raise ValueError("vertices must be a finite (n, 3) array")
    if faces.ndim != 2 or faces.shape[1] != 3:
        raise ValueError("faces must be an (m, 3) triangle array")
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
    normals = np.asarray(mesh.face_normals[face_indices], dtype=np.float64)
    return np.asarray(points, dtype=np.float64), normals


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
    Distances are normalized by the reference mean edge length.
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

    ref_points, ref_normals = _surface_samples(reference, sample_count, seed)
    cand_points, cand_normals = _surface_samples(candidate, sample_count, seed + 1)
    ref_tree = cKDTree(ref_points)
    cand_tree = cKDTree(cand_points)
    ref_to_cand_distance, ref_to_cand_index = cand_tree.query(ref_points, k=1)
    cand_to_ref_distance, cand_to_ref_index = ref_tree.query(cand_points, k=1)
    both_distances = np.concatenate((ref_to_cand_distance, cand_to_ref_distance))
    result.update({
        "symmetric_surface_distance_rms": float(
            np.sqrt(np.mean(both_distances ** 2))
        ),
        "symmetric_surface_distance_p95": float(np.percentile(both_distances, 95)),
        "symmetric_surface_distance_rms_over_mean_edge": float(
            np.sqrt(np.mean(both_distances ** 2)) / scale
        ),
        "symmetric_surface_distance_p95_over_mean_edge": float(
            np.percentile(both_distances, 95) / scale
        ),
    })

    # Compare sampled face normals at nearest sampled surface locations. This
    # is an area-sampled estimate, not exact point-to-triangle normal matching.
    paired_ref = cand_normals[ref_to_cand_index]
    paired_cand = ref_normals[cand_to_ref_index]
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
