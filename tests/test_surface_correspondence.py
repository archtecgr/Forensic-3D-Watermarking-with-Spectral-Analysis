import numpy as np

from dna_keyfile import save_dna_keyfile
from forensic_audit import run_audit
from generate_test_mesh import generate_sphere
from mesh_io import save_mesh
from spectral_engine import embed_watermark
from surface_correspondence import TriangleSurfaceIndex, bidirectional_surface_correspondence


def tetrahedron():
    vertices = np.array([
        [1.0, 1.0, 1.0], [-1.0, -1.0, 1.0],
        [-1.0, 1.0, -1.0], [1.0, -1.0, -1.0],
    ])
    faces = np.array([[0, 2, 1], [0, 1, 3], [0, 3, 2], [1, 2, 3]])
    return vertices, faces


def test_triangle_surface_projection_returns_barycentric_coordinates():
    vertices, faces = tetrahedron()
    triangle = vertices[faces[0]]
    center = triangle.mean(axis=0)
    normal = np.cross(triangle[1] - triangle[0], triangle[2] - triangle[0])
    normal /= np.linalg.norm(normal)
    query = center + 0.05 * normal

    index = TriangleSurfaceIndex(vertices, faces)
    projected, distances, face_ids, barycentric = index.query(query[None, :])

    assert np.allclose(projected[0], center, atol=1e-10)
    assert np.isclose(distances[0], 0.05, atol=1e-10)
    assert face_ids.shape == (1,)
    assert np.all(barycentric >= -1e-10)
    assert np.isclose(np.sum(barycentric[0]), 1.0, atol=1e-10)
    assert np.allclose(barycentric[0] @ vertices[faces[face_ids[0]]], projected[0])


def test_bidirectional_surface_correspondence_on_identical_mesh():
    vertices, faces = tetrahedron()
    result = bidirectional_surface_correspondence(vertices, faces, vertices, faces)
    assert np.max(result["reference_distances"]) < 1e-10
    assert np.max(result["reverse_distances"]) < 1e-10
    assert np.allclose(result["projected_reference"], vertices, atol=1e-10)


def test_surface_correspondence_full_audit_v3_positive_and_negative(tmp_path):
    vertices, faces = generate_sphere(radius=1.0, segments=16, rings=8)
    vertices = vertices * np.array([1.25, 0.90, 0.65])
    marked, metadata = embed_watermark(
        vertices, faces, "surface-correspondence-owner-key", 8, 1000,
        mass_scheme="consistent",
    )
    keyfile = tmp_path / "surface-v3.dna.npz"
    marked_path = tmp_path / "surface-marked.obj"
    plain_path = tmp_path / "surface-plain.obj"
    save_dna_keyfile(str(keyfile), metadata, "benchmark-password")
    save_mesh(str(marked_path), marked, faces)
    save_mesh(str(plain_path), vertices, faces)

    positive = run_audit(
        str(marked_path), str(keyfile), "benchmark-password",
        correlation_threshold=0.70, correspondence_method="surface",
    )
    negative = run_audit(
        str(plain_path), str(keyfile), "benchmark-password",
        correlation_threshold=0.70, correspondence_method="surface",
    )

    assert positive.verdict == "WATERMARK MATCH", positive.details
    assert positive.correlation >= 0.70
    assert positive.reference_surface_coverage >= 0.99
    assert positive.candidate_surface_coverage >= 0.99
    assert negative.verdict == "NO MATCH", negative.details


def test_surface_correspondence_rejects_low_overlap_as_inconclusive():
    vertices, faces = tetrahedron()
    # A distant candidate surface has no meaningful bidirectional overlap.
    shifted = vertices + np.array([20.0, 0.0, 0.0])
    result = bidirectional_surface_correspondence(vertices, faces, shifted, faces)
    reference_coverage = np.mean(result["reference_distances"] <= 0.04)
    candidate_coverage = np.mean(result["reverse_distances"] <= 0.04)
    assert reference_coverage == 0.0
    assert candidate_coverage == 0.0
