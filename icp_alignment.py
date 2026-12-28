"""Rigid ICP registration and mesh normalization utilities."""
from __future__ import annotations

import numpy as np
from scipy.spatial import cKDTree


def compute_centroid(points: np.ndarray) -> np.ndarray:
    points = np.asarray(points, dtype=np.float64)
    if points.ndim != 2 or points.shape[1] != 3 or not len(points):
        raise ValueError("Expected a non-empty (n, 3) point array.")
    return np.mean(points, axis=0)


def compute_scale(points: np.ndarray) -> float:
    centered = np.asarray(points, dtype=np.float64) - compute_centroid(points)
    scale = float(np.sqrt(np.mean(np.sum(centered * centered, axis=1))))
    return scale if scale > np.finfo(np.float64).tiny else 1.0


def normalize_mesh(vertices: np.ndarray):
    vertices = np.asarray(vertices, dtype=np.float64)
    if vertices.ndim != 2 or vertices.shape[1] != 3 or len(vertices) < 3 or not np.isfinite(vertices).all():
        raise ValueError("Mesh vertices must be a finite (n, 3) array.")
    centroid = compute_centroid(vertices)
    centered = vertices - centroid
    scale = compute_scale(centered)
    return centered / scale, centroid, scale


def anisotropic_normalize(vertices: np.ndarray) -> np.ndarray:
    """Compatibility alias: only translation and uniform scale are removed.

    PCA whitening is intentionally not used: it erases aspect-ratio evidence and
    amplifies noise on planar or nearly planar archaeological surfaces.
    """
    normalized, _, _ = normalize_mesh(vertices)
    return normalized


def adaptive_normalize(vertices: np.ndarray) -> np.ndarray:
    """Use shape-preserving translation + uniform scale normalization."""
    return anisotropic_normalize(vertices)


def _best_fit_transform(source: np.ndarray, target: np.ndarray):
    source_center = np.mean(source, axis=0)
    target_center = np.mean(target, axis=0)
    h = (source - source_center).T @ (target - target_center)
    u, _, vt = np.linalg.svd(h)
    rotation = vt.T @ u.T
    if np.linalg.det(rotation) < 0:
        vt[-1, :] *= -1
        rotation = vt.T @ u.T
    translation = target_center - rotation @ source_center
    return rotation, translation


def _principal_frame(points: np.ndarray):
    centered = points - np.mean(points, axis=0)
    covariance = centered.T @ centered / max(1, len(centered))
    values, vectors = np.linalg.eigh(covariance)
    order = np.argsort(values)[::-1]
    values, vectors = values[order], vectors[:, order]
    if np.linalg.det(vectors) < 0:
        vectors[:, -1] *= -1.0
    scale = max(float(values[0]), np.finfo(np.float64).tiny)
    relative_gaps = np.abs(np.diff(values)) / scale
    return values, vectors, relative_gaps


def _icp_refine(source: np.ndarray, target: np.ndarray, initial_rotation: np.ndarray,
                 max_iterations: int, tolerance: float, trim_fraction: float):
    """Refine a rigid transform on a deterministic sample; validate on all points."""
    max_points = 8000
    if max(len(source), len(target)) <= 20000:
        max_points = max(len(source), len(target))

    # Coordinate-sorted sampling is invariant to vertex-array reordering when
    # the coordinate frame is unchanged. Small meshes use every vertex.
    src_order = np.lexsort((source[:, 2], source[:, 1], source[:, 0]))
    tgt_order = np.lexsort((target[:, 2], target[:, 1], target[:, 0]))
    src_idx = src_order[np.linspace(0, len(src_order) - 1,
                                    min(len(src_order), max_points), dtype=np.int64)]
    tgt_idx = tgt_order[np.linspace(0, len(tgt_order) - 1,
                                    min(len(tgt_order), max_points), dtype=np.int64)]
    target_sample = target[tgt_idx]
    tree_sample = cKDTree(target_sample)

    aligned = source @ initial_rotation.T
    aligned_sample = aligned[src_idx].copy()
    total_rotation = initial_rotation.copy()
    previous = np.inf

    for iteration in range(min(int(max_iterations), 50)):
        distances, indices = tree_sample.query(aligned_sample, k=1)
        cutoff = np.quantile(distances, trim_fraction)
        keep = distances <= cutoff
        if np.count_nonzero(keep) < 3:
            raise ValueError("ICP could not find enough reliable correspondences.")

        rotation, translation = _best_fit_transform(
            aligned_sample[keep], target_sample[indices[keep]]
        )
        aligned = aligned @ rotation.T + translation
        aligned_sample = aligned_sample @ rotation.T + translation
        total_rotation = rotation @ total_rotation

        updated_distances, _ = tree_sample.query(aligned_sample, k=1)
        updated_cutoff = np.quantile(updated_distances, trim_fraction)
        residual = float(np.mean(updated_distances[updated_distances <= updated_cutoff]))
        if iteration >= 4 and abs(previous - residual) <= max(tolerance, abs(previous) * 1e-4):
            break
        previous = residual

    # The acceptance residual is always evaluated at full mesh resolution.
    full_tree = cKDTree(target)
    full_distances, _ = full_tree.query(aligned, k=1)
    full_cutoff = np.quantile(full_distances, trim_fraction)
    residual = float(np.mean(full_distances[full_distances <= full_cutoff]))
    return aligned, total_rotation, residual

def icp_align_candidates(source, target, max_iterations=100, tolerance=1e-7, trim_fraction=0.85):
    """Return rigid ICP hypotheses ordered by geometric residual.

    Multiple PCA sign hypotheses can fit symmetric geometry equally well.
    The forensic detector can score the watermark under each hypothesis rather
    than selecting an arbitrary geometrically equivalent orientation.
    """
    src, _, _ = normalize_mesh(source)
    tgt, _, _ = normalize_mesh(target)
    if not 0.5 <= trim_fraction <= 1.0:
        raise ValueError("trim_fraction must be between 0.5 and 1.")
    if max_iterations < 1 or tolerance <= 0:
        raise ValueError("max_iterations and tolerance must be positive.")

    starts = [np.eye(3)]
    _, src_frame, src_gaps = _principal_frame(src)
    _, tgt_frame, tgt_gaps = _principal_frame(tgt)
    if min(float(np.min(src_gaps)), float(np.min(tgt_gaps))) >= 1e-3:
        for signs in (
            (1.0, 1.0, 1.0),
            (1.0, -1.0, -1.0),
            (-1.0, 1.0, -1.0),
            (-1.0, -1.0, 1.0),
        ):
            rotation = tgt_frame @ np.diag(signs) @ src_frame.T
            if np.linalg.det(rotation) > 0.0 and not any(
                np.linalg.norm(rotation - existing) < 1e-8 for existing in starts
            ):
                starts.append(rotation)

    candidates = []
    for initial_rotation in starts:
        try:
            candidates.append(_icp_refine(
                src, tgt, initial_rotation, max_iterations, tolerance, trim_fraction
            ))
        except (ValueError, np.linalg.LinAlgError):
            continue
    if not candidates:
        raise ValueError("ICP failed for every initialization.")
    return sorted(candidates, key=lambda candidate: candidate[2])


def icp_align(source, target, max_iterations=100, tolerance=1e-7, trim_fraction=0.85):
    """Return the lowest-residual candidate from PCA-seeded trimmed ICP."""
    return icp_align_candidates(
        source, target, max_iterations=max_iterations,
        tolerance=tolerance, trim_fraction=trim_fraction
    )[0]

def resample_onto_target(source_vertices, target_vertices, target_faces):
    """Nearest-neighbour transfer retained for compatibility; returns source samples."""
    tree = cKDTree(np.asarray(source_vertices, dtype=np.float64))
    _, indices = tree.query(np.asarray(target_vertices, dtype=np.float64))
    return np.asarray(source_vertices)[indices]


def compute_correlation(signature_a, signature_b):
    a = np.asarray(signature_a, dtype=np.float64).ravel()
    b = np.asarray(signature_b, dtype=np.float64).ravel()
    if a.shape != b.shape or len(a) < 3:
        raise ValueError("Correlation requires equal-length vectors with at least three values.")
    if not np.isfinite(a).all() or not np.isfinite(b).all():
        raise ValueError("Correlation inputs must be finite.")
    ac, bc = a - np.mean(a), b - np.mean(b)
    denom = float(np.linalg.norm(ac) * np.linalg.norm(bc))
    return 0.0 if denom <= np.finfo(np.float64).tiny else float(np.dot(ac, bc) / denom)
