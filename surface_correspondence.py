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

    def query(self, points, chunk_size=4096):
        """Return exact closest points, distances, face IDs and barycentrics."""
        from trimesh.triangles import closest_point

        points = np.asarray(points, dtype=np.float64)
        if points.ndim != 2 or points.shape[1] != 3 or not np.isfinite(points).all():
            raise ValueError("Query points must be a finite (n, 3) array.")
        closest = np.empty_like(points)
        distances = np.empty(len(points), dtype=np.float64)
        face_ids = np.empty(len(points), dtype=np.int64)
        barycentric = np.empty((len(points), 3), dtype=np.float64)

        for start in range(0, len(points), int(chunk_size)):
            stop = min(start + int(chunk_size), len(points))
            block = points[start:stop]
            nearest_centroid_distance, _ = self.tree.query(block, k=1)
            # If T is the closest triangle, |p-centroid(T)| <=
            # distance(p,T) + radius(T) <= d(nearest centroid) + max_radius.
            # Therefore this radius query cannot omit the true closest triangle.
            radii = nearest_centroid_distance + self.max_radius + 1e-12
            candidate_lists = self.tree.query_ball_point(block, radii)
            for local_index, candidates in enumerate(candidate_lists):
                if not candidates:
                    raise RuntimeError("Triangle spatial index returned no candidates.")
                ids = np.asarray(candidates, dtype=np.int64)
                query_point = np.broadcast_to(block[local_index], (len(ids), 3))
                candidate_triangles = self.triangles[ids]
                projected = closest_point(candidate_triangles, query_point)
                squared = np.einsum(
                    "ij,ij->i", projected - query_point, projected - query_point
                )
                best = int(np.argmin(squared))
                output_index = start + local_index
                triangle_id = int(ids[best])
                point_on_surface = projected[best]
                closest[output_index] = point_on_surface
                distances[output_index] = np.sqrt(max(float(squared[best]), 0.0))
                face_ids[output_index] = triangle_id
                barycentric[output_index] = self._barycentric(
                    point_on_surface[None, :], self.triangles[triangle_id][None, :, :]
                )[0]

        return closest, distances, face_ids, barycentric


def bidirectional_surface_correspondence(reference_vertices, reference_faces,
                                         candidate_vertices, candidate_faces):
    """Project reference vertices onto candidate triangles and check reverse overlap."""
    reference_index = TriangleSurfaceIndex(reference_vertices, reference_faces)
    candidate_index = TriangleSurfaceIndex(candidate_vertices, candidate_faces)
    ref_points, ref_distances, ref_face_ids, ref_barycentric = candidate_index.query(
        reference_vertices
    )
    _, reverse_distances, _, _ = reference_index.query(candidate_vertices)
    return {
        "projected_reference": ref_points,
        "reference_distances": ref_distances,
        "reference_face_ids": ref_face_ids,
        "reference_barycentric": ref_barycentric,
        "reverse_distances": reverse_distances,
    }
