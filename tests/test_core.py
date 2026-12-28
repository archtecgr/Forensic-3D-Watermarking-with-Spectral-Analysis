import numpy as np
import pytest

from spectral_engine import build_cotangent_laplacian, compute_spectral_basis, compute_vertex_mass, embed_watermark
from dna_keyfile import save_dna_keyfile, load_dna_keyfile
from mesh_io import _load_obj, _deduplicate_stl_vertices, save_mesh
from forensic_audit import run_audit
from generate_test_mesh import generate_sphere
from icp_alignment import compute_correlation, icp_align


@pytest.fixture
def tetrahedron():
    vertices = np.array([
        [1.0, 1.0, 1.0], [-1.0, -1.0, 1.0],
        [-1.0, 1.0, -1.0], [1.0, -1.0, -1.0],
    ])
    faces = np.array([[0, 2, 1], [0, 1, 3], [0, 3, 2], [1, 2, 3]])
    return vertices, faces


def test_cotangent_operator_is_symmetric_psd_and_has_constant_null_mode(tetrahedron):
    vertices, faces = tetrahedron
    laplacian = build_cotangent_laplacian(vertices, faces).toarray()
    assert np.allclose(laplacian, laplacian.T)
    assert np.allclose(laplacian.sum(axis=1), 0.0, atol=1e-10)
    assert np.linalg.eigvalsh(laplacian).min() >= -1e-10


def test_spectral_basis_excludes_zero_mode_and_is_mass_normalized(tetrahedron):
    vertices, faces = tetrahedron
    values, basis = compute_spectral_basis(vertices, faces, k=2)
    assert values.shape == (2,)
    assert basis.shape == (4, 2)
    assert np.all(values > 0)
    assert np.isfinite(basis).all()


def test_watermark_and_authenticated_keyfile_round_trip(tmp_path, tetrahedron):
    vertices, faces = tetrahedron
    watermarked, metadata = embed_watermark(vertices, faces, "test-secret-key", 2, 1000)
    assert np.max(np.linalg.norm(watermarked - vertices, axis=1)) <= metadata["avg_edge_length"] / 1000 + 1e-12
    keyfile = tmp_path / "source.dna.npz"
    save_dna_keyfile(str(keyfile), metadata, "a-strong-password")
    loaded = load_dna_keyfile(str(keyfile), "a-strong-password")
    assert np.allclose(loaded["original_vertices"], vertices)
    assert np.array_equal(loaded["faces"], faces)
    assert np.allclose(loaded["payload"], metadata["payload"])
    assert loaded["format_version"] == 2
    assert loaded["mass_scheme"] == "lumped"


def test_wrong_password_is_rejected(tmp_path, tetrahedron):
    vertices, faces = tetrahedron
    _, metadata = embed_watermark(vertices, faces, "test-secret-key", 2)
    path = tmp_path / "source.dna.npz"
    save_dna_keyfile(str(path), metadata, "a-strong-password")
    with pytest.raises(ValueError, match="authentication failed"):
        load_dna_keyfile(str(path), "wrong-password")


def test_obj_negative_indices_and_polygon_triangulation(tmp_path):
    path = tmp_path / "negative.obj"
    path.write_text("v 0 0 0\nv 1 0 0\nv 1 1 0\nv 0 1 0\nf -4 -3 -2 -1\n", encoding="utf-8")
    vertices, faces = _load_obj(path)
    assert vertices.shape == (4, 3)
    assert faces.shape == (2, 3)
    assert faces.min() == 0 and faces.max() == 3


def test_stl_welding_merges_duplicate_facets():
    vertices = np.array([
        [0., 0., 0.], [1., 0., 0.], [0., 1., 0.],
        [0., 0., 0.], [1., 0., 0.], [0., 1., 0.],
    ])
    faces = np.array([[0, 1, 2], [3, 4, 5]])
    welded_vertices, welded_faces = _deduplicate_stl_vertices(vertices, faces)
    assert welded_vertices.shape == (3, 3)
    assert welded_faces.shape == (2, 3)


def test_correlation_rejects_mismatched_lengths():
    with pytest.raises(ValueError, match="equal-length"):
        compute_correlation(np.ones(3), np.ones(4))


def test_icp_reports_post_alignment_residual(tetrahedron):
    vertices, _ = tetrahedron
    angle = 0.35
    rotation = np.array([[np.cos(angle), -np.sin(angle), 0],
                         [np.sin(angle), np.cos(angle), 0], [0, 0, 1]])
    transformed = vertices @ rotation.T + np.array([4.0, -2.0, 7.0])
    aligned, _, error = icp_align(vertices, transformed, max_iterations=100)
    assert aligned.shape == vertices.shape
    assert error < 1e-6



@pytest.mark.parametrize("scale", [1e-8, 1.0, 1e8])
def test_spectral_solver_is_scale_robust(tetrahedron, scale):
    vertices, faces = tetrahedron
    reference_values, _ = compute_spectral_basis(vertices, faces, k=2)
    values, basis = compute_spectral_basis(vertices * scale, faces, k=2)
    assert np.isfinite(values).all()
    assert np.isfinite(basis).all()
    assert np.all(values > 0)
    assert np.allclose(values * scale * scale, reference_values, rtol=1e-5, atol=1e-8)


def test_full_audit_detects_owner_watermark_and_rejects_plain_mesh(tmp_path):
    vertices, faces = generate_sphere(radius=1.0, segments=12, rings=6)
    vertices = vertices * np.array([1.25, 0.90, 0.65])
    marked, metadata = embed_watermark(vertices, faces, "owner-key-for-audit-test", 8, 1000)
    keyfile = tmp_path / "owner.dna.npz"
    save_dna_keyfile(str(keyfile), metadata, "benchmark-password")
    marked_path = tmp_path / "marked.obj"
    plain_path = tmp_path / "plain.obj"
    transformed_path = tmp_path / "transformed.obj"
    save_mesh(str(marked_path), marked, faces)
    save_mesh(str(plain_path), vertices, faces)
    angle = 0.17
    rotation = np.array([[np.cos(angle), -np.sin(angle), 0],
                         [np.sin(angle), np.cos(angle), 0], [0, 0, 1]])
    transformed = 1.3 * (marked @ rotation.T) + np.array([2.0, -1.0, 0.5])
    save_mesh(str(transformed_path), transformed, faces)

    positive = run_audit(str(marked_path), str(keyfile), "benchmark-password", correlation_threshold=0.70)
    transformed_positive = run_audit(str(transformed_path), str(keyfile), "benchmark-password", correlation_threshold=0.70)
    negative = run_audit(str(plain_path), str(keyfile), "benchmark-password", correlation_threshold=0.70)
    assert positive.verdict == "WATERMARK MATCH", positive.details
    assert positive.correlation > 0.99
    assert transformed_positive.verdict == "WATERMARK MATCH", transformed_positive.details
    assert transformed_positive.correlation > 0.90
    assert negative.verdict == "NO MATCH"



def test_correlation_is_invariant_to_small_physical_units():
    a = np.array([1.0, -0.5, 0.2, 0.8, -1.2]) * 1e-20
    b = np.array([0.9, -0.4, 0.3, 0.7, -1.0]) * 1e-20
    assert compute_correlation(a, b) > 0.99



def test_icp_pca_initialization_recovers_rigidly_transformed_ellipsoid():
    vertices, _ = generate_sphere(radius=1.0, segments=24, rings=12)
    vertices = vertices * np.array([1.25, 0.90, 0.65])
    ax, ay, az = 0.12, -0.08, 0.17
    rx = np.array([[1, 0, 0], [0, np.cos(ax), -np.sin(ax)], [0, np.sin(ax), np.cos(ax)]])
    ry = np.array([[np.cos(ay), 0, np.sin(ay)], [0, 1, 0], [-np.sin(ay), 0, np.cos(ay)]])
    rz = np.array([[np.cos(az), -np.sin(az), 0], [np.sin(az), np.cos(az), 0], [0, 0, 1]])
    rotation = rz @ ry @ rx
    target = 1.35 * (vertices @ rotation.T) + np.array([3.2, -1.7, 0.8])
    aligned, _, error = icp_align(vertices, target)
    assert aligned.shape == vertices.shape
    assert error < 1e-4


def test_disconnected_spectral_basis_is_mass_orthonormal(tetrahedron):
    vertices, faces = tetrahedron
    disconnected_vertices = np.vstack((vertices, vertices + np.array([5.0, 0.0, 0.0])))
    disconnected_faces = np.vstack((faces, faces + 4))
    values, basis = compute_spectral_basis(disconnected_vertices, disconnected_faces, k=3)
    mass = compute_vertex_mass(disconnected_vertices, disconnected_faces)
    assert values.shape == (3,)
    assert basis.shape == (8, 3)
    assert np.all(values > 0)
    assert np.allclose(basis.T @ (mass[:, None] * basis), np.eye(3), atol=1e-7)


def test_audit_uses_indexed_correspondence_for_coincident_components(tmp_path, tetrahedron):
    vertices, faces = tetrahedron
    duplicated_vertices = np.vstack((vertices, vertices))
    duplicated_faces = np.vstack((faces, faces + 4))
    marked, metadata = embed_watermark(
        duplicated_vertices, duplicated_faces, "duplicate-component-key", 3, 1000
    )
    keyfile = tmp_path / "duplicate-components.dna.npz"
    marked_path = tmp_path / "duplicate-components-marked.obj"
    plain_path = tmp_path / "duplicate-components-plain.obj"
    save_dna_keyfile(str(keyfile), metadata, "a-strong-password")
    save_mesh(str(marked_path), marked, duplicated_faces)
    save_mesh(str(plain_path), duplicated_vertices, duplicated_faces)

    positive = run_audit(str(marked_path), str(keyfile), "a-strong-password")
    negative = run_audit(str(plain_path), str(keyfile), "a-strong-password")
    assert positive.verdict == "WATERMARK MATCH", positive.details
    assert positive.correlation > 0.90
    assert negative.verdict == "NO MATCH", negative.details


def test_consistent_mass_basis_is_orthonormal_on_disconnected_mesh(tetrahedron):
    from consistent_mass_engine import build_consistent_mass, compute_consistent_spectral_basis
    vertices, faces = tetrahedron
    single_values, single_basis, single_projected = compute_consistent_spectral_basis(
        vertices, faces, k=3
    )
    assert single_values.shape == (3,)
    assert single_basis.shape == (4, 3)
    assert np.allclose(single_basis.T @ single_projected, np.eye(3), atol=1e-8)

    disconnected_vertices = np.vstack((vertices, vertices + np.array([5.0, 0.0, 0.0])))
    disconnected_faces = np.vstack((faces, faces + 4))
    values, basis, projected = compute_consistent_spectral_basis(
        disconnected_vertices, disconnected_faces, k=3
    )
    mass = build_consistent_mass(disconnected_vertices, disconnected_faces)
    assert values.shape == (3,)
    assert basis.shape == (8, 3)
    assert projected.shape == basis.shape
    assert np.all(values > 0)
    assert np.allclose(basis.T @ projected, np.eye(3), atol=1e-8)
    assert np.allclose(projected, mass @ basis, atol=1e-10)


def test_consistent_mass_v3_keyfile_round_trip_and_full_audit(tmp_path):
    vertices, faces = generate_sphere(radius=1.0, segments=12, rings=6)
    vertices = vertices * np.array([1.25, 0.90, 0.65])
    marked, metadata = embed_watermark(
        vertices, faces, "consistent-mass-owner-key", 8, 1000,
        mass_scheme="consistent",
    )
    keyfile = tmp_path / "consistent-owner-v3.dna.npz"
    save_dna_keyfile(str(keyfile), metadata, "benchmark-password")
    loaded = load_dna_keyfile(str(keyfile), "benchmark-password")
    assert loaded["format_version"] == 3
    assert loaded["mass_scheme"] == "consistent"
    assert loaded["mass_projected_basis"].shape == metadata["eigenvectors"].shape
    assert np.allclose(loaded["mass_projected_basis"], metadata["mass_projected_basis"])

    marked_path = tmp_path / "consistent-marked.obj"
    plain_path = tmp_path / "consistent-plain.obj"
    save_mesh(str(marked_path), marked, faces)
    save_mesh(str(plain_path), vertices, faces)
    positive = run_audit(str(marked_path), str(keyfile), "benchmark-password")
    negative = run_audit(str(plain_path), str(keyfile), "benchmark-password")
    permutation = np.random.default_rng(42).permutation(len(vertices))
    inverse = np.empty_like(permutation)
    inverse[permutation] = np.arange(len(vertices))
    permuted_path = tmp_path / "consistent-permuted.obj"
    save_mesh(str(permuted_path), marked[permutation], inverse[faces])
    permuted = run_audit(str(permuted_path), str(keyfile), "benchmark-password")
    assert positive.verdict == "WATERMARK MATCH", positive.details
    assert positive.correlation > 0.99
    assert negative.verdict == "NO MATCH", negative.details
    assert permuted.verdict == "WATERMARK MATCH", permuted.details
    assert permuted.correlation > 0.90


def test_repeated_embeddings_use_canonical_spectral_eigenvector_signs():
    from consistent_mass_engine import compute_consistent_spectral_basis

    vertices, faces = generate_sphere(radius=1.0, segments=16, rings=8)
    values_a, basis_a, projected_a = compute_consistent_spectral_basis(
        vertices, faces, k=8
    )
    values_b, basis_b, projected_b = compute_consistent_spectral_basis(
        vertices, faces, k=8
    )

    assert np.allclose(values_a, values_b, rtol=1e-10, atol=1e-12)
    assert np.allclose(basis_a, basis_b, rtol=1e-9, atol=1e-10)
    assert np.allclose(projected_a, projected_b, rtol=1e-9, atol=1e-10)

    marked_a, _ = embed_watermark(
        vertices, faces, "repeatable-watermark-key", 8, 1000,
        mass_scheme="consistent",
    )
    marked_b, _ = embed_watermark(
        vertices, faces, "repeatable-watermark-key", 8, 1000,
        mass_scheme="consistent",
    )
    assert np.allclose(marked_a, marked_b, rtol=1e-9, atol=1e-12)

    lumped_a, _ = embed_watermark(
        vertices, faces, "repeatable-watermark-key", 8, 1000,
        mass_scheme="lumped",
    )
    lumped_b, _ = embed_watermark(
        vertices, faces, "repeatable-watermark-key", 8, 1000,
        mass_scheme="lumped",
    )
    assert np.allclose(lumped_a, lumped_b, rtol=1e-9, atol=1e-12)
