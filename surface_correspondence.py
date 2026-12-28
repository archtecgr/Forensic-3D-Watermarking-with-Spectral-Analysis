"""Exact triangle-surface correspondence for topology-changing mesh audits.

The spatial index is built over triangle centroids. A per-triangle radius bound
is used to query a guaranteed superset of possible nearest triangles; exact
point-to-triangle distances are then evaluated with trimesh's vectorized
triangle routine. This avoids an R-tree dependency while retaining exact
nearest-triangle selection (up to floating-point tolerance).
"""
from __future__ import annotations

import numpy as np
from scipy.spatial import cKDTree


class TriangleSurfaceIndex:
    def __init__(self, vertices, faces):
        self.vertices = np.asarray(vertices, dtype=np.float64)
        self.faces = np.asarray(faces, dtype=np.int64)
        if self.vertices.ndim != 2 or self.vertices.shape[1] != 3:
            raise ValueError("Surface vertices must have shape (n, 3).")
        if self.faces.ndim != 2 or self.faces.shape[1] != 3 or not len(self.faces):
            raise ValueError("Surface faces must be non-empty triangles.")
        if not np.isfinite(self.vertices).all():
            raise ValueError("Surface vertices must be finite.")
        if self.faces.min() < 0 or self.faces.max() >= len(self.vertices):
            raise ValueError("Surface face index is out of range.")
        self.triangles = self.vertices[self.faces]
        self.centroids = np.mean(self.triangles, axis=1)
        self.radii = np.max(
            np.linalg.norm(self.triangles - self.centroids[:, None, :], axis=2),
            axis=1,
        )
        self.max_radius = float(np.max(self.radii))
        self.tree = cKDTree(self.centroids)

    @staticmethod
    def _barycentric(points, triangles):
        a = triangles[:, 0]
        v0 = triangles[:, 1] - a
        v1 = triangles[:, 2] - a
        v2 = points - a
        d00 = np.einsum("ij,ij->i", v0, v0)
        d01 = np.einsum("ij,ij->i", v0, v1)
        d11 = np.einsum("ij,ij->i", v1, v1)
        d20 = np.einsum("ij,ij->i", v2, v0)
        d21 = np.einsum("ij,ij->i", v2, v1)
        denom = d00 * d11 - d01 * d01
        safe = np.where(np.abs(denom) > np.finfo(float).tiny, denom, 1.0)
        v = (d11 * d20 - d01 * d21) / safe
        w = (d00 * d21 - d01 * d20) / safe
        return np.column_stack((1.0 - v - w, v, w))


    def query(self, points, chunk_size=1024, max_distance=None):
        """Exact closest points, with an optional bounded-distance fast path."""
        from trimesh.triangles import closest_point
        points = np.asarray(points, dtype=np.float64)
        if points.ndim != 2 or points.shape[1] != 3 or not np.isfinite(points).all():
            raise ValueError("Query points must be a finite (n, 3) array.")
        closest = points.copy()
        distances = np.empty(len(points), dtype=np.float64)
        face_ids = np.full(len(points), -1, dtype=np.int64)
        barycentric = np.zeros((len(points), 3), dtype=np.float64)
        barycentric[:, 0] = 1.0
        for start in range(0, len(points), int(chunk_size)):
            stop = min(start + int(chunk_size), len(points))
            block = points[start:stop]
            nearest, _ = self.tree.query(block, k=1)
            if max_distance is None:
                near_local = np.arange(len(block), dtype=np.int64)
                far_local = np.empty(0, dtype=np.int64)
            else:
                lower_bound = np.maximum(0.0, nearest - self.max_radius)
                far_local = np.flatnonzero(lower_bound > float(max_distance))
                near_local = np.flatnonzero(lower_bound <= float(max_distance))
                if len(far_local):
                    distances[start + far_local] = lower_bound[far_local]
            if not len(near_local):
                continue
            near_points = block[near_local]
            radii = nearest[near_local] + self.max_radius + 1e-12
            candidate_lists = self.tree.query_ball_point(near_points, radii)
            counts = np.fromiter((len(ids) for ids in candidate_lists), dtype=np.int64)
            if np.any(counts == 0):
                raise RuntimeError("Triangle spatial index returned no candidates.")
            pair_queries = np.repeat(np.arange(len(near_points), dtype=np.int64), counts)
            pair_faces = np.concatenate([np.asarray(ids, dtype=np.int64) for ids in candidate_lists])
            query_points = near_points[pair_queries]
            projected = closest_point(self.triangles[pair_faces], query_points)
            squared = np.einsum("ij,ij->i", projected - query_points, projected - query_points)
            order = np.lexsort((squared, pair_queries))
            sorted_queries = pair_queries[order]
            first = np.r_[True, sorted_queries[1:] != sorted_queries[:-1]]
            best_pairs = order[first]
            output_indices = start + near_local[pair_queries[best_pairs]]
            best_faces = pair_faces[best_pairs]
            best_points = projected[best_pairs]
            closest[output_indices] = best_points
            distances[output_indices] = np.sqrt(np.maximum(squared[best_pairs], 0.0))
            face_ids[output_indices] = best_faces
            barycentric[output_indices] = self._barycentric(best_points, self.triangles[best_faces])
        return closest, distances, face_ids, barycentric


    def query_approx(self, points, k=32):
        """Fast registration-only projection onto the k nearest triangle centroids.

        This is deliberately approximate and must not be used for final
        correspondence scoring; query() performs the exact radius-bounded search.
        """
        from trimesh.triangles import closest_point

        points = np.asarray(points, dtype=np.float64)
        if points.ndim != 2 or points.shape[1] != 3 or not np.isfinite(points).all():
            raise ValueError("Query points must be a finite (n, 3) array.")
        k = max(1, min(int(k), len(self.triangles)))
        _, candidate_ids = self.tree.query(points, k=k)
        if k == 1:
            candidate_ids = candidate_ids[:, None]
        query_ids = np.repeat(np.arange(len(points), dtype=np.int64), k)
        face_ids = np.asarray(candidate_ids, dtype=np.int64).reshape(-1)
        query_points = points[query_ids]
        projected = closest_point(self.triangles[face_ids], query_points)
        squared = np.einsum("ij,ij->i", projected - query_points,
                            projected - query_points)
        order = np.lexsort((squared, query_ids))
        sorted_queries = query_ids[order]
        first = np.r_[True, sorted_queries[1:] != sorted_queries[:-1]]
        best = order[first]
        best_points = projected[best]
        best_faces = face_ids[best]
        return (
            best_points,
            np.sqrt(np.maximum(squared[best], 0.0)),
            best_faces,
            self._barycentric(best_points, self.triangles[best_faces]),
        )



def bidirectional_surface_correspondence(reference_vertices, reference_faces,
                                         candidate_vertices, candidate_faces,
                                         max_distance=0.04, approximate_k=64):
    """Project both directions; adapt search strategy for large fragmented meshes."""
    reference_index = TriangleSurfaceIndex(reference_vertices, reference_faces)
    candidate_index = TriangleSurfaceIndex(candidate_vertices, candidate_faces)
    approximate = (
        max(len(reference_vertices), len(candidate_vertices)) > 20000
        or max(reference_index.max_radius, candidate_index.max_radius) > 0.05
    )
    if approximate:
        ref_points, ref_distances, ref_face_ids, ref_barycentric = candidate_index.query_approx(
            reference_vertices, k=approximate_k
        )
        _, reverse_distances, _, _ = reference_index.query_approx(
            candidate_vertices, k=approximate_k
        )
    else:
        ref_points, ref_distances, ref_face_ids, ref_barycentric = candidate_index.query(
            reference_vertices, max_distance=max_distance
        )
        _, reverse_distances, _, _ = reference_index.query(
            candidate_vertices, max_distance=max_distance
        )
    return {
        "projected_reference": ref_points,
        "reference_distances": ref_distances,
        "reference_face_ids": ref_face_ids,
        "reference_barycentric": ref_barycentric,
        "reverse_distances": reverse_distances,
        "approximate": approximate,
    }


def _rigid_fit(source, target):
    source_center = np.mean(source, axis=0)
    target_center = np.mean(target, axis=0)
    u, _, vt = np.linalg.svd((source - source_center).T @ (target - target_center))
    rotation = vt.T @ u.T
    if np.linalg.det(rotation) < 0:
        vt[-1, :] *= -1.0
        rotation = vt.T @ u.T
    translation = target_center - rotation @ source_center
    return rotation, translation


def surface_icp_refine(aligned_source, target_vertices, target_faces,
                       max_iterations=35, trim_fraction=0.70,
                       max_sample_points=8000):
    """Refine an existing rigid alignment against target triangles, not vertices."""
    source = np.asarray(aligned_source, dtype=np.float64)
    target_vertices = np.asarray(target_vertices, dtype=np.float64)
    if source.ndim != 2 or source.shape[1] != 3 or len(source) < 3:
        raise ValueError("Source must contain at least three 3D points.")
    if not 0.5 <= float(trim_fraction) <= 1.0:
        raise ValueError("trim_fraction must be between 0.5 and 1.")
    index = TriangleSurfaceIndex(target_vertices, target_faces)
    order = np.lexsort((source[:, 2], source[:, 1], source[:, 0]))
    sample_indices = order[np.linspace(
        0, len(order) - 1, min(len(order), int(max_sample_points)), dtype=np.int64
    )]
    aligned = source.copy()
    total_rotation = np.eye(3)
    previous = np.inf
    for iteration in range(int(max_iterations)):
        projected, distances, _, _ = index.query_approx(aligned[sample_indices])
        cutoff = float(np.quantile(distances, trim_fraction))
        keep = distances <= cutoff
        if np.count_nonzero(keep) < 3:
            raise ValueError("Surface ICP found too few inlier correspondences.")
        rotation, translation = _rigid_fit(aligned[sample_indices][keep], projected[keep])
        aligned = aligned @ rotation.T + translation
        total_rotation = rotation @ total_rotation
        updated, updated_distances, _, _ = index.query_approx(aligned[sample_indices])
        updated_cutoff = float(np.quantile(updated_distances, trim_fraction))
        residual = float(np.mean(updated_distances[updated_distances <= updated_cutoff]))
        if residual < 1e-4:
            break
        if iteration >= 3 and abs(previous - residual) <= max(1e-8, abs(previous) * 1e-4):
            break
        previous = residual
    _, full_distances, _, _ = index.query_approx(aligned)
    cutoff = float(np.quantile(full_distances, trim_fraction))
    residual = float(np.mean(full_distances[full_distances <= cutoff]))
    return aligned, total_rotation, residual


def normalize_mesh_surface(vertices, faces):
    """Normalize by surface-area centroid and RMS radius, not vertex sampling density."""
    vertices = np.asarray(vertices, dtype=np.float64)
    faces = np.asarray(faces, dtype=np.int64)
    triangles = vertices[faces]
    cross = np.cross(
        triangles[:, 1] - triangles[:, 0],
        triangles[:, 2] - triangles[:, 0],
    )
    areas = 0.5 * np.linalg.norm(cross, axis=1)
    total_area = float(np.sum(areas))
    if not np.isfinite(total_area) or total_area <= np.finfo(float).tiny:
        raise ValueError("Surface normalization requires positive finite triangle area.")
    centroids = np.mean(triangles, axis=1)
    center = np.sum(areas[:, None] * centroids, axis=0) / total_area
    shifted = triangles - center
    # Exact area average of squared radius over each linear triangle.
    norms = np.einsum("fvi,fvi->fv", shifted, shifted)
    pair_dots = (
        np.einsum("fi,fi->f", shifted[:, 0], shifted[:, 1])
        + np.einsum("fi,fi->f", shifted[:, 1], shifted[:, 2])
        + np.einsum("fi,fi->f", shifted[:, 2], shifted[:, 0])
    )
    triangle_second_moment = (np.sum(norms, axis=1) + pair_dots) / 6.0
    mean_square_radius = float(np.sum(areas * triangle_second_moment) / total_area)
    scale = float(np.sqrt(max(mean_square_radius, np.finfo(float).tiny)))
    return (vertices - center) / scale, center, scale


def _area_weighted_principal_frame(vertices, faces):
    vertices = np.asarray(vertices, dtype=np.float64)
    faces = np.asarray(faces, dtype=np.int64)
    triangles = vertices[faces]
    areas = 0.5 * np.linalg.norm(
        np.cross(triangles[:, 1] - triangles[:, 0],
                 triangles[:, 2] - triangles[:, 0]), axis=1
    )
    total = float(np.sum(areas))
    center = np.sum(areas[:, None] * triangles.mean(axis=1), axis=0) / total
    shifted = triangles - center
    covariance_per_triangle = np.zeros((len(faces), 3, 3), dtype=np.float64)
    for i in range(3):
        covariance_per_triangle += np.einsum(
            "fi,fj->fij", shifted[:, i], shifted[:, i]
        ) / 6.0
    for i, j in ((0, 1), (1, 2), (2, 0)):
        covariance_per_triangle += (
            np.einsum("fi,fj->fij", shifted[:, i], shifted[:, j])
            + np.einsum("fi,fj->fij", shifted[:, j], shifted[:, i])
        ) / 12.0
    covariance = np.sum(areas[:, None, None] * covariance_per_triangle, axis=0) / total
    values, vectors = np.linalg.eigh(covariance)
    order = np.argsort(values)[::-1]
    values, vectors = values[order], vectors[:, order]
    if np.linalg.det(vectors) < 0:
        vectors[:, -1] *= -1.0
    gaps = np.abs(np.diff(values)) / max(float(values[0]), np.finfo(float).tiny)
    return vectors, gaps


def surface_icp_candidates(source_vertices, source_faces, target_vertices, target_faces,
                           max_iterations=15, trim_fraction=0.70,
                           max_sample_points=2500):
    """Generate PCA-seeded rigid hypotheses and refine each against target triangles."""
    source = np.asarray(source_vertices, dtype=np.float64)
    target = np.asarray(target_vertices, dtype=np.float64)
    source_frame, source_gaps = _area_weighted_principal_frame(source, source_faces)
    target_frame, target_gaps = _area_weighted_principal_frame(target, target_faces)
    starts = [np.eye(3)]
    if min(float(np.min(source_gaps)), float(np.min(target_gaps))) >= 1e-3:
        for signs in ((1.0, 1.0, 1.0), (1.0, -1.0, -1.0),
                      (-1.0, 1.0, -1.0), (-1.0, -1.0, 1.0)):
            rotation = target_frame @ np.diag(signs) @ source_frame.T
            if np.linalg.det(rotation) > 0 and not any(
                np.linalg.norm(rotation - existing) < 1e-8 for existing in starts
            ):
                starts.append(rotation)
    candidates = []
    for rotation in starts:
        try:
            refined, delta, residual = surface_icp_refine(
                source @ rotation.T, target, target_faces,
                max_iterations=max_iterations, trim_fraction=trim_fraction,
                max_sample_points=max_sample_points,
            )
            candidate = (refined, delta @ rotation, residual)
            candidates.append(candidate)
            # If the identity/first viable hypothesis already fits to sub-0.1%
            # of normalized scale, extra sign hypotheses add cost but little
            # geometric information. Non-symmetric shapes have a stable frame;
            # exact keyed scoring still happens after exact surface projection.
            if residual < 1e-3:
                break
        except (ValueError, np.linalg.LinAlgError, RuntimeError):
            continue
    if not candidates:
        raise ValueError("Surface ICP failed for every initialization.")
    return sorted(candidates, key=lambda item: item[2])
