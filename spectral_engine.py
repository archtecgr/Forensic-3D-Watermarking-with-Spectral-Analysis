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
    if vertices.ndim != 2 or vertices.shape[1] != 3 or len(vertices) < 3:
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



def _deterministic_start_vector(size):
    """Return a fixed, non-zero ARPACK start vector for reproducible solves."""
    rng = np.random.default_rng(0x5EED + int(size))
    vector = rng.standard_normal(int(size))
    return vector / np.linalg.norm(vector)


def _canonicalize_eigenspaces(vectors, eigenvalues, mass, relative_tolerance=1e-10):
    """Choose a deterministic mass-orthonormal basis, including repeated modes."""
    vectors = np.asarray(vectors, dtype=np.float64).copy()
    eigenvalues = np.asarray(eigenvalues, dtype=np.float64)
    projected = np.asarray(mass, dtype=np.float64)[:, None] * vectors
    start = 0
    while start < vectors.shape[1]:
        stop = start + 1
        scale = max(abs(float(eigenvalues[start])), np.finfo(float).tiny)
        while stop < vectors.shape[1] and abs(float(eigenvalues[stop] - eigenvalues[start])) <= relative_tolerance * scale:
            stop += 1
        block = vectors[:, start:stop]
        width = stop - start
        if width == 1:
            column = block[:, 0]
            magnitude = float(np.max(np.abs(column)))
            significant = np.flatnonzero(np.abs(column) > magnitude * 1e-10)
            pivot = int(significant[0]) if len(significant) else int(np.argmax(np.abs(column)))
            if column[pivot] < 0.0:
                block[:, 0] *= -1.0
            vectors[:, start:stop] = block
            start = stop
            continue
        residual = projected[:, start:stop].copy()
        coefficient_basis = []
        for _ in range(width):
            norms = np.linalg.norm(residual, axis=1)
            maximum = float(np.max(norms))
            if maximum <= np.finfo(float).tiny:
                raise RuntimeError("Could not construct a deterministic basis for a repeated eigenspace.")
            candidates = np.flatnonzero(norms >= maximum * (1.0 - 1e-8))
            pivot_row = int(candidates[0])
            coefficient = residual[pivot_row] / norms[pivot_row]
            coefficient_basis.append(coefficient)
            residual -= np.outer(residual @ coefficient, coefficient)
        vectors[:, start:stop] = block @ np.column_stack(coefficient_basis)
        start = stop
    return vectors

def compute_spectral_basis(vertices: np.ndarray, faces: np.ndarray, k: int = 20) -> tuple[np.ndarray, np.ndarray]:
    """Compute the k lowest positive FEM modes, including fragmented meshes.

    For disconnected meshes the spectrum is the union of each component's
    spectrum. Solving components separately avoids asking one global sparse
    eigensolve to return hundreds of null modes before reaching positive modes.
    """
    vertices, faces = _validate_mesh(vertices, faces)
    if int(k) < 1:
        raise ValueError("k must be at least 1.")
    if k >= len(vertices):
        raise ValueError(f"Requested {k} modes for a mesh with only {len(vertices)} vertices.")

    stiffness = build_cotangent_laplacian(vertices, faces)
    mass = compute_vertex_mass(vertices, faces)
    n_components, labels = connected_components(stiffness, directed=False, return_labels=True)

    if n_components == 1:
        mean_edge = compute_average_edge_length(vertices, faces)
        shift = -1e-9 / max(mean_edge * mean_edge, np.finfo(np.float64).tiny)
        try:
            values, vectors = eigsh(
                stiffness, k=min(len(vertices) - 1, k + 1), M=sparse.diags(mass),
                sigma=shift, which="LM", tol=1e-9,
                maxiter=max(5000, len(vertices) * 10),
                v0=_deterministic_start_vector(len(vertices))
            )
        except ArpackNoConvergence as exc:
            if exc.eigenvalues is None or len(exc.eigenvalues) < k + 1:
                raise RuntimeError(
                    "Spectral decomposition did not converge; repair or simplify the mesh."
                ) from exc
            values, vectors = exc.eigenvalues, exc.eigenvectors

        order = np.argsort(values)
        values, vectors = np.asarray(values)[order], np.asarray(vectors)[:, order]
        spectral_scale = max(float(np.max(np.abs(values))), np.finfo(np.float64).tiny)
        positive = values > max(1e-10 * spectral_scale, np.finfo(np.float64).tiny)
        values, vectors = values[positive][:k], vectors[:, positive][:, :k]
        if len(values) < k:
            raise RuntimeError(
                f"Only {len(values)} positive spectral modes were found; {k} requested."
            )
        norms = np.sqrt(np.sum(mass[:, None] * vectors * vectors, axis=0))
        vectors /= norms[None, :]
        vectors = _canonicalize_eigenspaces(vectors, values, mass)
        return values, vectors

    # The global spectrum of a disconnected mesh is the union of the spectra
    # of its connected components. Process larger components first, then use
    # the first positive eigenvalue of each remaining component as a pruning
    # bound against the current kth global eigenvalue.
    candidates = []
    component_ids = sorted(
        range(n_components),
        key=lambda component: int(np.count_nonzero(labels == component)),
        reverse=True
    )
    processed = 0

    for component in component_ids:
        vertex_ids = np.flatnonzero(labels == component)
        face_mask = labels[faces[:, 0]] == component
        component_faces_global = faces[face_mask]
        if len(vertex_ids) < 3 or len(component_faces_global) == 0:
            continue

        remap = np.full(len(vertices), -1, dtype=np.int64)
        remap[vertex_ids] = np.arange(len(vertex_ids))
        component_faces = remap[component_faces_global]
        component_vertices = vertices[vertex_ids]
        component_stiffness = build_cotangent_laplacian(component_vertices, component_faces)
        component_mass = compute_vertex_mass(component_vertices, component_faces)
        component_size = len(vertex_ids)

        need_full = processed < 12 or len(candidates) < k
        mode_count = k if need_full else 1

        def solve_component_modes(number: int):
            if component_size <= 2500:
                from scipy.linalg import eigh
                return eigh(
                    component_stiffness.toarray(), np.diag(component_mass),
                    subset_by_index=[0, min(component_size - 1, number)]
                )
            edge = compute_average_edge_length(component_vertices, component_faces)
            component_shift = -1e-9 / max(edge * edge, np.finfo(np.float64).tiny)
            return eigsh(
                component_stiffness, k=min(component_size - 1, number + 1),
                M=sparse.diags(component_mass), sigma=component_shift,
                which="LM", tol=1e-9, maxiter=max(5000, component_size * 10),
                v0=_deterministic_start_vector(component_size)
            )

        try:
            values, vectors = solve_component_modes(mode_count)
        except ArpackNoConvergence as exc:
            if exc.eigenvalues is None or len(exc.eigenvalues) < 2:
                processed += 1
                continue
            values, vectors = exc.eigenvalues, exc.eigenvectors

        order = np.argsort(values)
        values, vectors = np.asarray(values)[order], np.asarray(vectors)[:, order]
        spectral_scale = max(float(np.max(np.abs(values))), np.finfo(np.float64).tiny)
        positive = values > max(1e-10 * spectral_scale, np.finfo(np.float64).tiny)
        values, vectors = values[positive], vectors[:, positive]
        if len(values) == 0:
            processed += 1
            continue

        if not need_full and len(candidates) >= k:
            current_threshold = sorted(item[0] for item in candidates)[k - 1]
            if float(values[0]) > current_threshold:
                processed += 1
                continue
            try:
                values, vectors = solve_component_modes(k)
                order = np.argsort(values)
                values, vectors = np.asarray(values)[order], np.asarray(vectors)[:, order]
                spectral_scale = max(float(np.max(np.abs(values))), np.finfo(np.float64).tiny)
                positive = values > max(1e-10 * spectral_scale, np.finfo(np.float64).tiny)
                values, vectors = values[positive], vectors[:, positive]
            except Exception:
                processed += 1
                continue

        for mode_index, eigenvalue in enumerate(values[:k]):
            norm = float(np.sqrt(np.sum(component_mass * vectors[:, mode_index] ** 2)))
            if norm > np.finfo(np.float64).tiny:
                candidates.append((
                    float(eigenvalue), vertex_ids, vectors[:, mode_index] / norm
                ))
        processed += 1

    candidates.sort(key=lambda item: item[0])
    if len(candidates) < k:
        raise RuntimeError(
            f"Only {len(candidates)} positive spectral modes were found across "
            f"{n_components} components; {k} requested."
        )

    eigenvalues = np.asarray([item[0] for item in candidates[:k]], dtype=np.float64)
    eigenvectors = np.zeros((len(vertices), k), dtype=np.float64)
    for mode_index, (_, vertex_ids, vector) in enumerate(candidates[:k]):
        eigenvectors[vertex_ids, mode_index] = vector
    eigenvectors = _canonicalize_eigenspaces(eigenvectors, eigenvalues, mass)
    return eigenvalues, eigenvectors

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


def embed_watermark(vertices, faces, secret_key, num_coefficients=10, safety_divisor=1000.0, mass_scheme="lumped"):
    vertices, faces = _validate_mesh(vertices, faces)
    if safety_divisor < 1:
        raise ValueError("safety_divisor must be at least 1.")
    avg_edge = compute_average_edge_length(vertices, faces)
    displacement_scale = avg_edge / float(safety_divisor)
    if mass_scheme == "lumped":
        eigenvalues, eigenvectors = compute_spectral_basis(vertices, faces, k=num_coefficients)
        mass_projected_basis = None
    elif mass_scheme == "consistent":
        from consistent_mass_engine import compute_consistent_spectral_basis
        eigenvalues, eigenvectors, mass_projected_basis = compute_consistent_spectral_basis(
            vertices, faces, k=num_coefficients
        )
    else:
        raise ValueError("mass_scheme must be 'lumped' or 'consistent'.")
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
        "mass_scheme": mass_scheme,
        "mass_projected_basis": mass_projected_basis,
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
                              displacement_scale=1.0, payload=None,
                              mass_projected_basis=None):
    """Recover FEM coefficients using the mass convention stored in the keyfile."""
    normals = compute_vertex_normals(baseline_vertices, baseline_faces)
    diff = np.asarray(suspect_vertices) - np.asarray(baseline_vertices)
    displacement = np.sum(diff * normals, axis=1)
    if mass_projected_basis is not None:
        projected_basis = np.asarray(mass_projected_basis, dtype=np.float64)
        if projected_basis.shape != np.asarray(eigenvectors).shape:
            raise ValueError("Mass-projected basis has inconsistent dimensions.")
        projection = projected_basis.T @ displacement
    else:
        mass = compute_vertex_mass(baseline_vertices, baseline_faces) if vertex_mass is None else np.asarray(vertex_mass)
        projection = np.asarray(eigenvectors).T @ (mass * displacement)
    if payload is None:
        return projection
    max_magnitude = float(np.max(np.abs(np.asarray(eigenvectors) @ np.asarray(payload))))
    if max_magnitude <= 1e-15 or displacement_scale <= 0:
        raise ValueError("Invalid stored watermark scale or payload.")
    return projection * coordinate_scale * max_magnitude / displacement_scale
