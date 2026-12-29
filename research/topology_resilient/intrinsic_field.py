"""Research-only multi-scale intrinsic surface-field watermark prototype.

This module is deliberately isolated from the production embedding and audit
paths. It defines a keyed scalar field from graph-geodesic distance to an
intrinsic seed and several broad radial basis functions. The first detector
supports aligned candidates and transfers the reference field through exact
closest-triangle projection; rigid registration is a later research stage.

This is an experimental hypothesis, not a validated watermarking method.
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
from surface_correspondence import (
    TriangleSurfaceIndex,
    normalize_mesh_surface,
    surface_icp_candidates,
)


_DEFAULT_CENTERS = tuple(float(x) for x in np.linspace(0.08, 0.92, 16))
_DEFAULT_WIDTHS = tuple(0.055 for _ in _DEFAULT_CENTERS)


def _area_weighted_centroid(vertices: np.ndarray, faces: np.ndarray) -> np.ndarray:
    tri = vertices[faces]
    cross = np.cross(tri[:, 1] - tri[:, 0], tri[:, 2] - tri[:, 0])
    areas = 0.5 * np.linalg.norm(cross, axis=1)
    if np.any(areas <= np.finfo(float).tiny):
        raise ValueError("Mesh contains degenerate or zero-area triangles.")
    return np.average(tri.mean(axis=1), axis=0, weights=areas)


def _intrinsic_seed(vertices: np.ndarray, faces: np.ndarray) -> np.ndarray:
    """Return the full set of equally best intrinsic seed candidates.

    No vertex-index tie-break is used. When geometry and local descriptors
    cannot distinguish symmetric vertices, all tied vertices contribute
    equally to the geodesic field. This makes the anchor representation
    set-valued rather than arbitrarily selecting one indexed vertex.
    """
    center = _area_weighted_centroid(vertices, faces)
    edges = np.vstack((faces[:, [0, 1]], faces[:, [1, 2]], faces[:, [2, 0]]))
    edges = np.unique(np.sort(edges, axis=1), axis=0)
    lengths = np.linalg.norm(vertices[edges[:, 0]] - vertices[edges[:, 1]], axis=1)
    degree = np.bincount(edges.ravel(), minlength=len(vertices))
    incident_area = compute_vertex_mass(vertices, faces)
    mean_edge = np.zeros(len(vertices), dtype=np.float64)
    edge_sum = np.zeros(len(vertices), dtype=np.float64)
    np.add.at(edge_sum, edges[:, 0], lengths)
    np.add.at(edge_sum, edges[:, 1], lengths)
    np.divide(edge_sum, degree, out=mean_edge, where=degree > 0)
    radial = np.linalg.norm(vertices - center, axis=1)

    candidates = np.arange(len(vertices), dtype=np.int64)
    for descriptor in (radial, degree.astype(np.float64), incident_area, mean_edge):
        values = descriptor[candidates]
        minimum = float(np.min(values))
        tolerance = 1e-10 * max(float(np.ptp(values)), abs(minimum), 1e-12)
        candidates = candidates[np.abs(values - minimum) <= tolerance]
    if len(candidates) == 0:
        raise RuntimeError("Could not select an intrinsic seed set.")
    return candidates


def _geodesic_distance(vertices: np.ndarray, faces: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    n_components = connected_components(
        sparse.coo_matrix(
            (
                np.ones(2 * len(faces) * 3, dtype=np.float64),
                (
                    np.concatenate((faces[:, 0], faces[:, 1], faces[:, 1],
                                    faces[:, 2], faces[:, 2], faces[:, 0])),
                    np.concatenate((faces[:, 1], faces[:, 0], faces[:, 2],
                                    faces[:, 1], faces[:, 0], faces[:, 2])),
                ),
            ),
            shape=(len(vertices), len(vertices)),
        ).tocsr(),
        directed=False,
        return_labels=False,
    )
    if n_components != 1:
        raise ValueError(
            "The first intrinsic-field prototype requires one connected component; "
            "fragmented-mesh support is a separate research task."
        )

    edges = np.vstack((faces[:, [0, 1]], faces[:, [1, 2]], faces[:, [2, 0]]))
    edges = np.unique(np.sort(edges, axis=1), axis=0)
    lengths = np.linalg.norm(vertices[edges[:, 0]] - vertices[edges[:, 1]], axis=1)
    rows = np.concatenate((edges[:, 0], edges[:, 1]))
    cols = np.concatenate((edges[:, 1], edges[:, 0]))
    weights = np.concatenate((lengths, lengths))
    graph = sparse.coo_matrix((weights, (rows, cols)), shape=(len(vertices), len(vertices))).tocsr()
    seeds = _intrinsic_seed(vertices, faces)
    seed_distances = np.atleast_2d(
        np.asarray(dijkstra(graph, directed=False, indices=seeds), dtype=np.float64)
    )
    distances = np.mean(seed_distances, axis=0)
    if not np.isfinite(distances).all() or float(np.max(distances)) <= np.finfo(float).tiny:
        raise ValueError("Could not construct finite geodesic distances for this mesh.")
    return distances, seeds


def generate_intrinsic_field(
    vertices,
    faces,
    secret_key: str,
    centers=_DEFAULT_CENTERS,
    widths=_DEFAULT_WIDTHS,
) -> tuple[np.ndarray, dict]:
    """Generate a deterministic, keyed multi-scale scalar field on a mesh."""
    vertices, faces = _validate_mesh(vertices, faces)
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("A non-empty secret key is required.")
    centers = np.asarray(centers, dtype=np.float64)
    widths = np.asarray(widths, dtype=np.float64)
    if centers.ndim != 1 or widths.shape != centers.shape or len(centers) < 2:
        raise ValueError("centers and widths must be matching one-dimensional arrays.")
    if np.any((centers < 0.0) | (centers > 1.0)) or np.any(widths <= 0.0):
        raise ValueError("Field centers must be in [0, 1] and widths must be positive.")

    distances, seed = _geodesic_distance(vertices, faces)
    diameter = float(np.max(distances))
    coordinate = distances / diameter
    # Orthogonalize the sampled radial features in the area-weighted
    # inner product before applying the key-derived coefficients. The former
    # direct Gaussian sum had a low effective rank and produced wrong-key
    # correlations above the frozen 0.70 gate.
    mass = compute_vertex_mass(vertices, faces)
    if np.any(mass <= 0.0) or not np.isfinite(mass).all():
        raise ValueError("The mesh must have finite positive vertex masses.")
    basis = np.empty((len(vertices), len(centers)), dtype=np.float64)
    for column, (center, width) in enumerate(zip(centers, widths)):
        z = (coordinate - center) / width
        basis[:, column] = np.exp(-0.5 * z * z)
        weighted_mean = float(np.sum(mass * basis[:, column]) / np.sum(mass))
        basis[:, column] -= weighted_mean

    weighted_basis = np.sqrt(mass)[:, None] * basis
    q, r, pivots = pivoted_qr(weighted_basis, mode="economic", pivoting=True)
    diagonal = np.abs(np.diag(r))
    if len(diagonal) == 0 or float(diagonal[0]) <= np.finfo(float).tiny:
        raise RuntimeError("The intrinsic radial feature basis has no usable rank.")
    rank_tolerance = (
        np.finfo(float).eps * max(weighted_basis.shape) * float(diagonal[0])
    )
    basis_rank = int(np.count_nonzero(diagonal > rank_tolerance))
    if basis_rank < 2:
        raise RuntimeError("The intrinsic radial feature basis has fewer than two independent channels.")
    q = q[:, :basis_rank]
    r = r[:basis_rank, :basis_rank]
    # Fix the QR sign ambiguity using a positive diagonal convention so a
    # row/vertex permutation does not arbitrarily flip keyed basis channels.
    qr_signs = np.where(np.diag(r) < 0.0, -1.0, 1.0)
    q *= qr_signs[None, :]
    r *= qr_signs[:, None]
    seed_bytes = hashlib.sha256(secret_key.encode("utf-8")).digest()
    rng = np.random.default_rng(int.from_bytes(seed_bytes[:8], "big"))
    coefficients = rng.standard_normal(basis_rank)
    coefficients /= max(float(np.linalg.norm(coefficients)), np.finfo(float).tiny)
    orthogonal_basis = q / np.sqrt(mass)[:, None]
    field = orthogonal_basis @ coefficients
    weighted_mean = float(np.sum(mass * field) / np.sum(mass))
    field -= weighted_mean
    peak = float(np.max(np.abs(field)))
    if peak <= np.finfo(float).tiny:
        raise RuntimeError("The intrinsic field has no usable variation.")
    field /= peak
    return field, {
        "seed_vertices": seed.copy(),
        "geodesic_diameter": diameter,
        "centers": centers.copy(),
        "widths": widths.copy(),
        "coefficients": coefficients.copy(),
        "basis_rank": basis_rank,
        "selected_feature_indices": pivots[:basis_rank].copy(),
        "field_mean_before_normalization": weighted_mean,
    }


def embed_intrinsic_field(
    vertices,
    faces,
    secret_key: str,
    safety_divisor: float = 1000.0,
) -> tuple[np.ndarray, dict]:
    """Embed the research field as a small normal displacement."""
    vertices, faces = _validate_mesh(vertices, faces)
    if not np.isfinite(safety_divisor) or safety_divisor < 1.0:
        raise ValueError("safety_divisor must be finite and at least 1.")
    field, field_info = generate_intrinsic_field(vertices, faces, secret_key)
    normals = compute_vertex_normals(vertices, faces)
    average_edge = compute_average_edge_length(vertices, faces)
    amplitude = average_edge / float(safety_divisor)
    marked = vertices + normals * (field * amplitude)[:, None]
    metadata = {
        "method": "intrinsic_multiscale_surface_field_v1",
        "secret_key_hash": hashlib.sha256(secret_key.encode("utf-8")).hexdigest(),
        "safety_divisor": float(safety_divisor),
        "average_edge_length": average_edge,
        "amplitude": amplitude,
        "field_info": field_info,
        "reference_vertices": vertices.copy(),
        "reference_faces": faces.copy(),
        "reference_field": field.copy(),
        "reference_normals": normals.copy(),
    }
    return marked, metadata


def detect_intrinsic_field(
    candidate_vertices,
    candidate_faces,
    metadata: dict,
    secret_key: str,
    correlation_threshold: float = 0.70,
    register: bool = False,
) -> dict:
    """Detect the keyed field on an aligned candidate via surface transfer.

    Candidate vertices are projected to the original unmarked reference
    surface. Their signed normal offsets are compared with the keyed reference
    field interpolated at the same barycentric locations. When register=True,
    area-weighted surface normalization and multi-hypothesis surface ICP
    estimate rigid pose and uniform scale before signal scoring. The research
    metadata sidecar is not a production keyfile format.
    """
    candidate_vertices, candidate_faces = _validate_mesh(candidate_vertices, candidate_faces)
    if metadata.get("method") != "intrinsic_multiscale_surface_field_v1":
        raise ValueError("Unsupported intrinsic-field metadata.")
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("A non-empty secret key is required.")
    if not 0.0 < float(correlation_threshold) <= 1.0:
        raise ValueError("correlation_threshold must be in (0, 1].")
    supplied_hash = hashlib.sha256(secret_key.encode("utf-8")).hexdigest()
    if supplied_hash != metadata["secret_key_hash"]:
        # Still compute the wrong-key field: a key mismatch should be measured
        # as a negative control, not short-circuited by metadata inspection.
        pass

    reference_vertices = np.asarray(metadata["reference_vertices"], dtype=np.float64)
    reference_faces = np.asarray(metadata["reference_faces"], dtype=np.int64)

    if register:
        try:
            reference_normalized, reference_center, reference_scale = normalize_mesh_surface(
                reference_vertices, reference_faces
            )
            candidate_normalized, _, candidate_scale = normalize_mesh_surface(
                candidate_vertices, candidate_faces
            )
            hypotheses = surface_icp_candidates(
                candidate_normalized,
                candidate_faces,
                reference_normalized,
                reference_faces,
            )
        except (ValueError, RuntimeError, np.linalg.LinAlgError) as exc:
            return {
                "verdict": "INCONCLUSIVE",
                "correlation": 0.0,
                "registration_performed": True,
                "reason": f"Rigid registration failed: {exc}",
            }

        registered_results = []
        for aligned_normalized, rotation, residual in hypotheses:
            aligned_reference_frame = (
                aligned_normalized * reference_scale + reference_center
            )
            result = detect_intrinsic_field(
                aligned_reference_frame,
                candidate_faces,
                metadata,
                secret_key,
                correlation_threshold=correlation_threshold,
                register=False,
            )
            result["registration_performed"] = True
            result["registration_residual"] = float(residual)
            result["registration_scale_ratio"] = float(reference_scale / candidate_scale)
            result["registration_rotation"] = np.asarray(rotation).copy()
            registered_results.append(result)

        if not registered_results:
            return {
                "verdict": "INCONCLUSIVE",
                "correlation": 0.0,
                "registration_performed": True,
                "reason": "No valid rigid-registration hypotheses were produced.",
            }
        best = max(registered_results, key=lambda item: item["correlation"])
        best["registration_hypotheses_scored"] = len(registered_results)
        best["reason"] = (
            "Research-only registered surface-field result. Translation, "
            "rotation, and uniform scale were estimated before signal scoring. "
            "The best raw correlation across the geometric hypotheses is "
            "reported; registration quality and signal correlation remain "
            "separate. No adversarial validation is performed."
        )
        return best

    reference_field, _ = generate_intrinsic_field(reference_vertices, reference_faces, secret_key)
    reference_normals = np.asarray(metadata["reference_normals"], dtype=np.float64)

    index = TriangleSurfaceIndex(reference_vertices, reference_faces)
    projected, distances, face_ids, barycentric = index.query(candidate_vertices)
    valid = face_ids >= 0
    if np.count_nonzero(valid) < 3:
        return {
            "verdict": "INCONCLUSIVE",
            "correlation": 0.0,
            "valid_correspondences": int(np.count_nonzero(valid)),
            "registration_performed": False,
            "reason": "Too few candidate vertices could be projected to the reference surface.",
        }

    selected_faces = reference_faces[face_ids[valid]]
    weights = barycentric[valid]
    expected = np.sum(reference_field[selected_faces] * weights, axis=1)
    normals = np.sum(reference_normals[selected_faces] * weights[:, :, None], axis=1)
    normal_lengths = np.linalg.norm(normals, axis=1)
    normals = np.divide(
        normals, normal_lengths[:, None], out=np.zeros_like(normals),
        where=normal_lengths[:, None] > np.finfo(float).tiny,
    )
    observed = np.einsum("ij,ij->i", candidate_vertices[valid] - projected[valid], normals)

    expected_centered = expected - np.mean(expected)
    observed_centered = observed - np.mean(observed)
    denominator = float(np.linalg.norm(expected_centered) * np.linalg.norm(observed_centered))
    correlation = (
        float(np.dot(expected_centered, observed_centered) / denominator)
        if denominator > np.finfo(float).tiny else 0.0
    )
    key_matches = supplied_hash == metadata["secret_key_hash"]
    correlation_verdict = "MATCH" if correlation >= float(correlation_threshold) else "NO MATCH"
    # The key identity is an independent required condition. Keep the raw
    # correlation verdict visible: the first prototype can produce high
    # wrong-key correlations because its radial basis functions are correlated.
    verdict = "MATCH" if key_matches and correlation_verdict == "MATCH" else "NO MATCH"
    return {
        "verdict": verdict,
        "correlation": correlation,
        "valid_correspondences": int(np.count_nonzero(valid)),
        "candidate_vertex_count": int(len(candidate_vertices)),
        "median_projection_distance": float(np.median(distances[valid])),
        "p95_projection_distance": float(np.percentile(distances[valid], 95)),
        "registration_performed": False,
        "key_hash_matches": key_matches,
        "correlation_verdict": correlation_verdict,
        "reason": (
            "Research-only aligned surface-field result. A match requires both "
            "the stored key identity and the correlation threshold. The raw "
            "correlation is reported separately from the key-identity gate. "
            "This aligned mode performs no registration or adversarial validation."
        ),
    }
