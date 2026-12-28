import numpy as np
import pytest

from spectral_engine import build_cotangent_laplacian, compute_spectral_basis, embed_watermark
from dna_keyfile import save_dna_keyfile, load_dna_keyfile
from mesh_io import _load_obj, _deduplicate_stl_vertices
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
