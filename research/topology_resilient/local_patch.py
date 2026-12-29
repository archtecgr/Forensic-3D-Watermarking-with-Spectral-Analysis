"""Research-only keyed local-patch signature watermark prototype.

Candidate B is independent of Candidate A's single-anchor radial field. It
constructs a set of intrinsic geodesic anchors by farthest-point sampling,
builds overlapping local radial patch features around those anchors, and
orthogonalizes the resulting area-weighted feature bank before keyed modulation.

This prototype is experimental, requires connected meshes, and is not part of
the production API, GUI, keyfile format, or forensic audit path.
"""
from __future__ import annotations

import hashlib
import numpy as np
from scipy import sparse
from scipy.linalg import qr as pivoted_qr
from scipy.sparse.csgraph import dijkstra, connected_components

from spectral_engine import (
    _validate_mesh,
    compute_average_edge_length,
    compute_vertex_mass,
    compute_vertex_normals,
)
from surface_correspondence import TriangleSurfaceIndex


_PATCH_CENTERS = (0.12, 0.32, 0.55, 0.78)
_PATCH_WIDTHS = (0.11, 0.14, 0.17, 0.19)


def _build_graph(vertices: np.ndarray, faces: np.ndarray) -> sparse.csr_matrix:
    edges = np.vstack((faces[:, [0, 1]], faces[:, [1, 2]], faces[:, [2, 0]]))
    edges = np.unique(np.sort(edges, axis=1), axis=0)
    lengths = np.linalg.norm(vertices[edges[:, 0]] - vertices[edges[:, 1]], axis=1)
    rows = np.concatenate((edges[:, 0], edges[:, 1]))
    cols = np.concatenate((edges[:, 1], edges[:, 0]))
    weights = np.concatenate((lengths, lengths))
    return sparse.coo_matrix(
        (weights, (rows, cols)), shape=(len(vertices), len(vertices))
    ).tocsr()


def _initial_anchor_set(vertices: np.ndarray, faces: np.ndarray) -> np.ndarray:
    """Choose an invariant set of equally best vertices near the area centroid."""
    tri = vertices[faces]
    areas = 0.5 * np.linalg.norm(
        np.cross(tri[:, 1] - tri[:, 0], tri[:, 2] - tri[:, 0]), axis=1
    )
    center = np.average(tri.mean(axis=1), axis=0, weights=areas)
    edges = np.vstack((faces[:, [0, 1]], faces[:, [1, 2]], faces[:, [2, 0]]))
    edges = np.unique(np.sort(edges, axis=1), axis=0)
    lengths = np.linalg.norm(vertices[edges[:, 0]] - vertices[edges[:, 1]], axis=1)
    degree = np.bincount(edges.ravel(), minlength=len(vertices))
    mass = compute_vertex_mass(vertices, faces)
    edge_sum = np.zeros(len(vertices), dtype=np.float64)
    np.add.at(edge_sum, edges[:, 0], lengths)
    np.add.at(edge_sum, edges[:, 1], lengths)
    mean_edge = np.divide(
        edge_sum, degree, out=np.zeros_like(edge_sum), where=degree > 0
    )
    radial = np.linalg.norm(vertices - center, axis=1)

    candidates = np.arange(len(vertices), dtype=np.int64)
    for descriptor in (radial, degree.astype(np.float64), mass, mean_edge):
        values = descriptor[candidates]
        minimum = float(np.min(values))
        tolerance = 1e-10 * max(float(np.ptp(values)), abs(minimum), 1e-12)
        candidates = candidates[np.abs(values - minimum) <= tolerance]
    return candidates


def _intrinsic_anchor_distances(
    vertices: np.ndarray, faces: np.ndarray, anchor_count: int = 8
) -> tuple[list[np.ndarray], list[np.ndarray]]:
    graph = _build_graph(vertices, faces)
    if connected_components(graph, directed=False, return_labels=False) != 1:
        raise ValueError(
            "The local-patch prototype currently requires one connected component."
        )
    anchors = _initial_anchor_set(vertices, faces)
    anchor_sets: list[np.ndarray] = [anchors]
    distances_by_anchor: list[np.ndarray] = []

    for _ in range(int(anchor_count)):
        raw = np.atleast_2d(
            np.asarray(dijkstra(graph, directed=False, indices=anchors), dtype=np.float64)
        )
        distances = np.mean(raw, axis=0)
        if not np.isfinite(distances).all() or float(np.max(distances)) <= np.finfo(float).tiny:
            raise ValueError("Could not compute finite intrinsic anchor distances.")
        distances_by_anchor.append(distances)
        if len(anchor_sets) >= int(anchor_count):
            break
        if not distances_by_anchor[:-1]:
            nearest = distances.copy()
        else:
            nearest = np.minimum.reduce(distances_by_anchor)
        farthest = float(np.max(nearest))
        tolerance = 1e-10 * max(farthest, 1e-12)
        next_anchors = np.flatnonzero(nearest >= farthest - tolerance)
        if not len(next_anchors):
            raise RuntimeError("Farthest-point anchor selection produced no candidates.")
        anchor_sets.append(next_anchors)
        anchors = next_anchors

    return anchor_sets, distances_by_anchor


def generate_local_patch_field(
    vertices,
    faces,
    secret_key: str,
    anchor_count: int = 8,
) -> tuple[np.ndarray, dict]:
    """Generate a deterministic key-modulated bank of overlapping local patches."""
    vertices, faces = _validate_mesh(vertices, faces)
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("A non-empty secret key is required.")
    if not 2 <= int(anchor_count) <= 16:
        raise ValueError("anchor_count must be between 2 and 16.")

    anchor_sets, anchor_distances = _intrinsic_anchor_distances(
        vertices, faces, anchor_count=anchor_count
    )
    mass = compute_vertex_mass(vertices, faces)
    if np.any(mass <= 0.0) or not np.isfinite(mass).all():
        raise ValueError("The mesh must have finite positive vertex masses.")

    features = []
    for distances in anchor_distances:
        coordinate = distances / max(float(np.max(distances)), np.finfo(float).tiny)
        for center, width in zip(_PATCH_CENTERS, _PATCH_WIDTHS):
            z = (coordinate - center) / width
            feature = np.exp(-0.5 * z * z)
            feature -= float(np.sum(mass * feature) / np.sum(mass))
            features.append(feature)
    basis = np.column_stack(features)
    weighted_basis = np.sqrt(mass)[:, None] * basis
    q, r, pivots = pivoted_qr(weighted_basis, mode="economic", pivoting=True)
    diagonal = np.abs(np.diag(r))
    if not len(diagonal) or float(diagonal[0]) <= np.finfo(float).tiny:
        raise RuntimeError("The local-patch feature bank has no usable rank.")
    tolerance = np.finfo(float).eps * max(weighted_basis.shape) * float(diagonal[0])
    rank = int(np.count_nonzero(diagonal > tolerance))
    if rank < 2:
        raise RuntimeError("The local-patch feature bank has fewer than two independent channels.")
    q = q[:, :rank]
    r = r[:rank, :rank]
    signs = np.where(np.diag(r) < 0.0, -1.0, 1.0)
    q *= signs[None, :]
    r *= signs[:, None]

    key_seed = hashlib.sha256(secret_key.encode("utf-8")).digest()
    rng = np.random.default_rng(int.from_bytes(key_seed[:8], "big"))
    coefficients = rng.standard_normal(rank)
    coefficients /= max(float(np.linalg.norm(coefficients)), np.finfo(float).tiny)
    field = (q / np.sqrt(mass)[:, None]) @ coefficients
    field -= float(np.sum(mass * field) / np.sum(mass))
    peak = float(np.max(np.abs(field)))
    if peak <= np.finfo(float).tiny:
        raise RuntimeError("The local-patch field has no usable variation.")
    field /= peak

    return field, {
        "anchor_count": len(anchor_sets),
        "anchor_set_sizes": np.asarray([len(x) for x in anchor_sets], dtype=np.int64),
        "basis_rank": rank,
        "coefficients": coefficients.copy(),
        "selected_feature_indices": pivots[:rank].copy(),
        "patch_centers": np.asarray(_PATCH_CENTERS, dtype=np.float64),
        "patch_widths": np.asarray(_PATCH_WIDTHS, dtype=np.float64),
    }


def embed_local_patch_signature(
    vertices,
    faces,
    secret_key: str,
    safety_divisor: float = 1000.0,
    anchor_count: int = 8,
) -> tuple[np.ndarray, dict]:
    """Embed the local-patch field as a small normal displacement."""
    vertices, faces = _validate_mesh(vertices, faces)
    if not np.isfinite(safety_divisor) or safety_divisor < 1.0:
        raise ValueError("safety_divisor must be finite and at least 1.")
    field, info = generate_local_patch_field(
        vertices, faces, secret_key, anchor_count=anchor_count
    )
    normals = compute_vertex_normals(vertices, faces)
    average_edge = compute_average_edge_length(vertices, faces)
    amplitude = average_edge / float(safety_divisor)
    marked = vertices + normals * (field * amplitude)[:, None]
    metadata = {
        "method": "keyed_local_patch_signature_v1",
        "secret_key_hash": hashlib.sha256(secret_key.encode("utf-8")).hexdigest(),
        "safety_divisor": float(safety_divisor),
        "average_edge_length": average_edge,
        "amplitude": amplitude,
        "field_info": info,
        "reference_vertices": vertices.copy(),
        "reference_faces": faces.copy(),
        "reference_field": field.copy(),
        "reference_normals": normals.copy(),
    }
    return marked, metadata


def detect_local_patch_signature(
    candidate_vertices,
    candidate_faces,
    metadata: dict,
    secret_key: str,
    correlation_threshold: float = 0.70,
) -> dict:
    """Detect a local-patch signature on an aligned candidate surface."""
    candidate_vertices, candidate_faces = _validate_mesh(candidate_vertices, candidate_faces)
    if metadata.get("method") != "keyed_local_patch_signature_v1":
        raise ValueError("Unsupported local-patch metadata.")
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("A non-empty secret key is required.")
    if not 0.0 < float(correlation_threshold) <= 1.0:
        raise ValueError("correlation_threshold must be in (0, 1].")

    reference_vertices = np.asarray(metadata["reference_vertices"], dtype=np.float64)
    reference_faces = np.asarray(metadata["reference_faces"], dtype=np.int64)
    expected_field, _ = generate_local_patch_field(
        reference_vertices,
        reference_faces,
        secret_key,
        anchor_count=int(metadata["field_info"]["anchor_count"]),
    )
    reference_normals = np.asarray(metadata["reference_normals"], dtype=np.float64)
    index = TriangleSurfaceIndex(reference_vertices, reference_faces)
    projected, distances, face_ids, barycentric = index.query(candidate_vertices)
    valid = face_ids >= 0
    if np.count_nonzero(valid) < 3:
        return {
            "verdict": "INCONCLUSIVE",
            "correlation": 0.0,
            "valid_correspondences": int(np.count_nonzero(valid)),
            "reason": "Too few candidate vertices could be projected to the reference surface.",
        }

    selected_faces = reference_faces[face_ids[valid]]
    weights = barycentric[valid]
    expected = np.sum(expected_field[selected_faces] * weights, axis=1)
    normals = np.sum(reference_normals[selected_faces] * weights[:, :, None], axis=1)
    lengths = np.linalg.norm(normals, axis=1)
    normals = np.divide(
        normals, lengths[:, None], out=np.zeros_like(normals),
        where=lengths[:, None] > np.finfo(float).tiny,
    )
    observed = np.einsum(
        "ij,ij->i", candidate_vertices[valid] - projected[valid], normals
    )
    expected_centered = expected - np.mean(expected)
    observed_centered = observed - np.mean(observed)
    denominator = float(np.linalg.norm(expected_centered) * np.linalg.norm(observed_centered))
    correlation = (
        float(np.dot(expected_centered, observed_centered) / denominator)
        if denominator > np.finfo(float).tiny else 0.0
    )
    key_matches = (
        hashlib.sha256(secret_key.encode("utf-8")).hexdigest()
        == metadata["secret_key_hash"]
    )
    correlation_verdict = (
        "MATCH" if correlation >= float(correlation_threshold) else "NO MATCH"
    )
    verdict = "MATCH" if key_matches and correlation_verdict == "MATCH" else "NO MATCH"
    return {
        "verdict": verdict,
        "correlation": correlation,
        "correlation_verdict": correlation_verdict,
        "key_hash_matches": key_matches,
        "valid_correspondences": int(np.count_nonzero(valid)),
        "candidate_vertex_count": int(len(candidate_vertices)),
        "median_projection_distance": float(np.median(distances[valid])),
        "p95_projection_distance": float(np.percentile(distances[valid], 95)),
        "basis_rank": int(metadata["field_info"]["basis_rank"]),
        "reason": (
            "Research-only aligned local-patch result. A match requires both "
            "stored key identity and the raw correlation threshold. The "
            "metadata sidecar is plaintext and is not a production keyfile."
        ),
    }
