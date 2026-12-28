"""Spectral mesh watermarking using the FEM cotangent Laplace--Beltrami operator."""
from __future__ import annotations

import hashlib
import numpy as np
from scipy import sparse
from scipy.sparse.csgraph import connected_components
from scipy.sparse.linalg import eigsh, ArpackNoConvergence


def _validate_mesh(vertices, faces):
    vertices = np.asarray(vertices, dtype=np.float64)
    faces = np.asarray(faces, dtype=np.int64)
    if vertices.ndim != 2 or vertices.shape[1] != 3 or len(vertices) < 4:
        raise ValueError("A mesh must contain at least four 3D vertices.")
    if faces.ndim != 2 or faces.shape[1] != 3 or len(faces) < 1:
        raise ValueError("A mesh must contain triangular faces.")
    if not np.isfinite(vertices).all():
        raise ValueError("Mesh vertices contain non-finite values.")
    if faces.min() < 0 or faces.max() >= len(vertices):
        raise ValueError("Face indices are outside the vertex array.")
    return vertices, faces


def compute_vertex_normals(vertices: np.ndarray, faces: np.ndarray) -> np.ndarray:
    vertices, faces = _validate_mesh(vertices, faces)
    normals = np.zeros_like(vertices)
    tri = vertices[faces]
    face_normals = np.cross(tri[:, 1] - tri[:, 0], tri[:, 2] - tri[:, 0])
    for corner in range(3):
        np.add.at(normals, faces[:, corner], face_normals)
    lengths = np.linalg.norm(normals, axis=1, keepdims=True)
    np.divide(normals, lengths, out=normals, where=lengths > np.finfo(np.float64).tiny)
    return normals


def compute_average_edge_length(vertices: np.ndarray, faces: np.ndarray) -> float:
    vertices, faces = _validate_mesh(vertices, faces)
    edges = np.vstack((faces[:, [0, 1]], faces[:, [1, 2]], faces[:, [2, 0]]))
    edges = np.unique(np.sort(edges, axis=1), axis=0)
    lengths = np.linalg.norm(vertices[edges[:, 0]] - vertices[edges[:, 1]], axis=1)
    if not len(lengths) or not np.isfinite(lengths).all() or np.max(lengths) <= 0:
        raise ValueError("Mesh has no valid non-zero edges.")
    return float(np.mean(lengths))


def build_cotangent_laplacian(vertices: np.ndarray, faces: np.ndarray) -> sparse.csr_matrix:
    """Return the positive-semidefinite cotangent stiffness matrix."""
    vertices, faces = _validate_mesh(vertices, faces)
    n = len(vertices)
    rows, cols, values = [], [], []
    mass = np.zeros(n, dtype=np.float64)
    tri = vertices[faces]
    areas2 = np.linalg.norm(np.cross(tri[:, 1] - tri[:, 0], tri[:, 2] - tri[:, 0]), axis=1)
    areas = 0.5 * areas2
    extent = float(np.linalg.norm(np.ptp(vertices, axis=0)))
    area_tolerance = max(extent * extent * 1e-14, np.finfo(np.float64).tiny)
    if np.any(areas <= area_tolerance):
        raise ValueError("Mesh contains degenerate or near-zero-area triangles.")
    for f, p in zip(faces, tri):
        for corner in range(3):
            i, j, opposite = f[corner], f[(corner + 1) % 3], f[(corner + 2) % 3]
            a, b = p[corner] - p[(corner + 2) % 3], p[(corner + 1) % 3] - p[(corner + 2) % 3]
            cot = float(np.dot(a, b) / max(np.linalg.norm(np.cross(a, b)), area_tolerance))
            weight = 0.5 * cot
            rows.extend((i, j, i, j))
            cols.extend((j, i, i, j))
            values.extend((-weight, -weight, weight, weight))
    stiffness = sparse.coo_matrix((values, (rows, cols)), shape=(n, n)).tocsr()
    stiffness.sum_duplicates()
    return stiffness


def compute_vertex_mass(vertices, faces):
    """Return lumped vertex areas used by the FEM generalized eigenproblem."""
    vertices, faces = _validate_mesh(vertices, faces)
    tri = vertices[faces]
    area = 0.5 * np.linalg.norm(np.cross(tri[:, 1] - tri[:, 0], tri[:, 2] - tri[:, 0]), axis=1)
    mass = np.zeros(len(vertices), dtype=np.float64)
    np.add.at(mass, faces.ravel(), np.repeat(area / 3.0, 3))
    if np.any(mass <= np.finfo(np.float64).tiny):
        raise ValueError("Mesh contains isolated vertices or zero-area regions.")
    return mass


_lumped_mass = compute_vertex_mass


def compute_spectral_basis(vertices: np.ndarray, faces: np.ndarray, k: int = 20) -> tuple[np.ndarray, np.ndarray]:
    """Compute the first k positive FEM eigenpairs: L phi = lambda M phi.

    The constant nullspace is removed by filtering all near-zero eigenvalues,
    not by assuming it is the first eigenpair (disconnected meshes have several).
    Eigenvectors are mass-normalized and ordered by increasing eigenvalue.
    """
    vertices, faces = _validate_mesh(vertices, faces)
    if int(k) < 1:
        raise ValueError("k must be at least 1.")
    n = len(vertices)
    if k >= n:
        raise ValueError(f"Requested {k} modes for a mesh with only {n} vertices.")
    stiffness = build_cotangent_laplacian(vertices, faces)
    mass = _lumped_mass(vertices, faces)
    n_components = connected_components(stiffness, directed=False, return_labels=False)
    requested = min(n - 1, k + int(n_components) + 4)
    mean_edge = compute_average_edge_length(vertices, faces)
    shift = -1e-9 / max(mean_edge * mean_edge, np.finfo(np.float64).tiny)

    if n <= 1200 and requested >= n - 1:
        from scipy.linalg import eigh
        values, vectors = eigh(stiffness.toarray(), np.diag(mass))
    else:
        try:
            values, vectors = eigsh(
                stiffness, k=requested, M=sparse.diags(mass), sigma=shift,
                which="LM", tol=1e-9, maxiter=max(5000, n * 10)
            )
        except ArpackNoConvergence as exc:
            if exc.eigenvalues is None or len(exc.eigenvalues) < k + int(n_components):
                raise RuntimeError("Spectral decomposition did not converge; repair or simplify the mesh.") from exc
            values, vectors = exc.eigenvalues, exc.eigenvectors

    order = np.argsort(values)
    values, vectors = np.asarray(values)[order], np.asarray(vectors)[:, order]
    spectral_scale = max(float(np.max(np.abs(values))), np.finfo(np.float64).tiny)
    zero_tol = max(1e-10 * spectral_scale, np.finfo(np.float64).tiny)
    positive = values > zero_tol
    values, vectors = values[positive], vectors[:, positive]
    if len(values) < k:
        raise RuntimeError(f"Only {len(values)} positive spectral modes were found; {k} requested.")
    values, vectors = values[:k], vectors[:, :k]
    # Explicit mass normalization protects downstream projections.
    norms = np.sqrt(np.sum(mass[:, None] * vectors * vectors, axis=0))
    vectors /= norms[None, :]
    return values, vectors


def generate_watermark_payload(secret_key: str, num_coefficients: int) -> np.ndarray:
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("A non-empty secret key is required.")
    if num_coefficients < 1:
        raise ValueError("num_coefficients must be positive.")
    seed = int.from_bytes(hashlib.sha256(secret_key.encode("utf-8")).digest(), "big")
    rng = np.random.default_rng(seed)
    payload = rng.standard_normal(int(num_coefficients))
    norm = np.linalg.norm(payload)
    if norm <= 1e-15:
        raise RuntimeError("Could not derive a non-zero watermark payload.")
    return payload / norm


def embed_watermark(vertices, faces, secret_key, num_coefficients=10, safety_divisor=1000.0):
    vertices, faces = _validate_mesh(vertices, faces)
    if safety_divisor < 1:
        raise ValueError("safety_divisor must be at least 1.")
    avg_edge = compute_average_edge_length(vertices, faces)
    displacement_scale = avg_edge / float(safety_divisor)
    eigenvalues, eigenvectors = compute_spectral_basis(vertices, faces, k=num_coefficients)
    payload = generate_watermark_payload(secret_key, eigenvectors.shape[1])
    normals = compute_vertex_normals(vertices, faces)
    magnitudes = eigenvectors @ payload
    max_mag = float(np.max(np.abs(magnitudes)))
    if max_mag <= np.finfo(np.float64).tiny:
        raise RuntimeError("The selected spectral basis produced no usable displacement.")
    magnitudes /= max_mag
    watermarked = vertices + normals * (magnitudes[:, None] * displacement_scale)
    metadata = {
        "secret_key_hash": hashlib.sha256(secret_key.encode("utf-8")).hexdigest(),
        "num_coefficients": int(eigenvectors.shape[1]),
        "safety_divisor": float(safety_divisor),
        "avg_edge_length": avg_edge,
        "displacement_scale": displacement_scale,
        "eigenvalues": eigenvalues,
        "eigenvectors": eigenvectors,
        "vertex_mass": compute_vertex_mass(vertices, faces),
        "payload": payload,
        "original_vertices": vertices.copy(),
        "faces": faces.copy(),
    }
    return watermarked, metadata


def extract_spectral_signature(vertices: np.ndarray, faces: np.ndarray, k: int = 10) -> np.ndarray:
    _, basis = compute_spectral_basis(vertices, faces, k=k)
    coeffs = basis.T @ vertices
    return np.concatenate((np.sum(coeffs * coeffs, axis=1), coeffs.ravel()))


def extract_watermark_payload(suspect_vertices, baseline_vertices, baseline_faces, eigenvectors,
                              vertex_mass=None, coordinate_scale=1.0,
                              displacement_scale=1.0, payload=None):
    """Recover FEM coefficients with the matching lumped-mass inner product."""
    normals = compute_vertex_normals(baseline_vertices, baseline_faces)
    diff = np.asarray(suspect_vertices) - np.asarray(baseline_vertices)
    displacement = np.sum(diff * normals, axis=1)
    mass = compute_vertex_mass(baseline_vertices, baseline_faces) if vertex_mass is None else np.asarray(vertex_mass)
    projection = np.asarray(eigenvectors).T @ (mass * displacement)
    if payload is None:
        return projection
    max_magnitude = float(np.max(np.abs(np.asarray(eigenvectors) @ np.asarray(payload))))
    if max_magnitude <= 1e-15 or displacement_scale <= 0:
        raise ValueError("Invalid stored watermark scale or payload.")
    return projection * coordinate_scale * max_magnitude / displacement_scale
