"""Research-only heat-method geodesic distance primitives for Candidate D.

This module computes approximate intrinsic distances on a triangle mesh. It does
not embed or detect watermarks and is not part of the production API.
"""
from __future__ import annotations

import warnings

import numpy as np
from scipy import sparse
from scipy.sparse.linalg import MatrixRankWarning, spsolve


def _validate_inputs(vertices, faces, source_vertices):
    vertices = np.asarray(vertices, dtype=np.float64)
    faces = np.asarray(faces, dtype=np.int64)
    sources = np.unique(np.asarray(source_vertices, dtype=np.int64).reshape(-1))
    if vertices.ndim != 2 or vertices.shape[1] != 3 or len(vertices) < 3:
        raise ValueError("vertices must have shape (n, 3) with at least three rows.")
    if faces.ndim != 2 or faces.shape[1] != 3 or len(faces) < 1:
        raise ValueError("faces must have shape (m, 3) with at least one triangle.")
    if not np.isfinite(vertices).all():
        raise ValueError("vertices must contain only finite coordinates.")
    if np.any(faces < 0) or np.any(faces >= len(vertices)):
        raise ValueError("faces contain an out-of-range vertex index.")
    if len(sources) == 0 or np.any(sources < 0) or np.any(sources >= len(vertices)):
        raise ValueError("source_vertices must contain valid vertex indices.")
    if np.any(
        (faces[:, 0] == faces[:, 1])
        | (faces[:, 1] == faces[:, 2])
        | (faces[:, 0] == faces[:, 2])
    ):
        raise ValueError("faces must not contain repeated vertex indices.")
    return vertices, faces, sources


def _cotangent_operators(vertices, faces):
    """Return positive-semidefinite cotangent stiffness and lumped area mass."""
    triangles = vertices[faces]
    edge_01 = triangles[:, 1] - triangles[:, 0]
    edge_02 = triangles[:, 2] - triangles[:, 0]
    cross = np.cross(edge_01, edge_02)
    twice_area = np.linalg.norm(cross, axis=1)
    if np.any(twice_area <= np.finfo(np.float64).eps):
        raise ValueError("mesh contains degenerate or zero-area triangles.")
    areas = 0.5 * twice_area

    cot_0 = np.einsum(
        "ij,ij->i", triangles[:, 1] - triangles[:, 0],
        triangles[:, 2] - triangles[:, 0]
    ) / twice_area
    cot_1 = np.einsum(
        "ij,ij->i", triangles[:, 0] - triangles[:, 1],
        triangles[:, 2] - triangles[:, 1]
    ) / twice_area
    cot_2 = np.einsum(
        "ij,ij->i", triangles[:, 0] - triangles[:, 2],
        triangles[:, 1] - triangles[:, 2]
    ) / twice_area

    rows, cols, values = [], [], []
    for first, second, weight in (
        (faces[:, 1], faces[:, 2], 0.5 * cot_0),
        (faces[:, 0], faces[:, 2], 0.5 * cot_1),
        (faces[:, 0], faces[:, 1], 0.5 * cot_2),
    ):
        rows.extend((first, second, first, second))
        cols.extend((first, second, second, first))
        values.extend((weight, weight, -weight, -weight))
    stiffness = sparse.coo_matrix(
        (
            np.concatenate([np.asarray(value).reshape(-1) for value in values]),
            (
                np.concatenate([np.asarray(value).reshape(-1) for value in rows]),
                np.concatenate([np.asarray(value).reshape(-1) for value in cols]),
            ),
        ),
        shape=(len(vertices), len(vertices)),
    ).tocsr()
    stiffness.sum_duplicates()

    mass = np.zeros(len(vertices), dtype=np.float64)
    np.add.at(mass, faces.reshape(-1), np.repeat(areas / 3.0, 3))
    if np.any(mass <= 0.0) or not np.isfinite(mass).all():
        raise ValueError("every vertex must have finite positive incident area.")

    unique_edges = np.vstack(
        (faces[:, [0, 1]], faces[:, [1, 2]], faces[:, [2, 0]])
    )
    unique_edges = np.unique(np.sort(unique_edges, axis=1), axis=0)
    mean_edge = float(np.mean(
        np.linalg.norm(
            vertices[unique_edges[:, 0]] - vertices[unique_edges[:, 1]], axis=1
        )
    ))
    return stiffness, mass, areas, cross, twice_area, mean_edge


def compute_heat_distance(
    vertices,
    faces,
    source_vertices,
    *,
    time_scale: float = 1.0,
) -> np.ndarray:
    """Approximate geodesic distance to a vertex source region.

    The implementation follows the two-solve heat method:
    (1) diffuse an area-weighted source distribution, (2) normalize the
    negative heat gradient, then (3) recover a scalar distance by a
    Poisson solve with the source region pinned to zero.

    time_scale multiplies mean-edge-length squared and must be positive.
    The input must be a connected triangle mesh with no isolated vertices.
    """
    vertices, faces, sources = _validate_inputs(
        vertices, faces, source_vertices
    )
    if not np.isfinite(time_scale) or time_scale <= 0.0:
        raise ValueError("time_scale must be finite and positive.")

    stiffness, mass, areas, cross, twice_area, mean_edge = (
        _cotangent_operators(vertices, faces)
    )

    # Connectivity is a topological property. Do not infer it from cotangent
    # weights: valid edge weights can cancel to zero on some triangulations.
    edges = np.vstack(
        (faces[:, [0, 1]], faces[:, [1, 2]], faces[:, [2, 0]])
    )
    edges = np.unique(np.sort(edges, axis=1), axis=0)
    adjacency = sparse.coo_matrix(
        (
            np.ones(2 * len(edges), dtype=np.float64),
            (
                np.concatenate((edges[:, 0], edges[:, 1])),
                np.concatenate((edges[:, 1], edges[:, 0])),
            ),
        ),
        shape=(len(vertices), len(vertices)),
    ).tocsr()
    component_count, _ = sparse.csgraph.connected_components(
        adjacency, directed=False, return_labels=True
    )
    if component_count != 1:
        raise ValueError(
            "Candidate D heat distance currently requires one connected component."
        )

    heat_time = float(time_scale) * mean_edge * mean_edge
    source_weights = mass[sources] / float(np.sum(mass[sources]))
    heat_rhs = np.zeros(len(vertices), dtype=np.float64)
    heat_rhs[sources] = source_weights
    heat_matrix = sparse.diags(mass) + heat_time * stiffness

    with warnings.catch_warnings():
        warnings.simplefilter("error", MatrixRankWarning)
        heat = spsolve(heat_matrix.tocsc(), heat_rhs)
    if not np.isfinite(heat).all():
        raise RuntimeError("heat diffusion solve returned non-finite values.")

    triangles = vertices[faces]
    normals = cross / twice_area[:, None]
    grad_phi_0 = np.cross(normals, triangles[:, 2] - triangles[:, 1]) / twice_area[:, None]
    grad_phi_1 = np.cross(normals, triangles[:, 0] - triangles[:, 2]) / twice_area[:, None]
    grad_phi_2 = np.cross(normals, triangles[:, 1] - triangles[:, 0]) / twice_area[:, None]
    heat_gradient = (
        heat[faces[:, 0], None] * grad_phi_0
        + heat[faces[:, 1], None] * grad_phi_1
        + heat[faces[:, 2], None] * grad_phi_2
    )
    gradient_norm = np.linalg.norm(heat_gradient, axis=1)
    direction = np.zeros_like(heat_gradient)
    valid = gradient_norm > np.finfo(np.float64).eps
    direction[valid] = -heat_gradient[valid] / gradient_norm[valid, None]

    poisson_rhs = np.zeros(len(vertices), dtype=np.float64)
    for local_index, basis_gradient in enumerate(
        (grad_phi_0, grad_phi_1, grad_phi_2)
    ):
        contribution = areas * np.einsum(
            "ij,ij->i", basis_gradient, direction
        )
        np.add.at(poisson_rhs, faces[:, local_index], contribution)

    free = np.ones(len(vertices), dtype=np.float64)
    free[sources] = 0.0
    projection = sparse.diags(free)
    poisson_matrix = (
        projection @ stiffness @ projection
        + sparse.diags(1.0 - free)
    )
    poisson_rhs *= free
    with warnings.catch_warnings():
        warnings.simplefilter("error", MatrixRankWarning)
        distance = spsolve(poisson_matrix.tocsc(), poisson_rhs)
    if not np.isfinite(distance).all():
        raise RuntimeError("Poisson distance solve returned non-finite values.")

    distance -= float(np.min(distance[sources]))
    if float(np.min(distance)) < -1e-8 * max(mean_edge, 1.0):
        raise RuntimeError("heat method produced materially negative distances.")
    return np.maximum(distance, 0.0)
