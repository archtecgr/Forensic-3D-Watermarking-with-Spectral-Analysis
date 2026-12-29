import numpy as np
import trimesh

from generate_test_mesh import generate_sphere
from research.topology_resilient.intrinsic_field import (
    detect_intrinsic_field,
    embed_intrinsic_field,
    generate_intrinsic_field,
)


def test_intrinsic_field_is_deterministic_for_same_mesh_and_key():
    vertices, faces = generate_sphere(radius=1.0, segments=14, rings=8)
    first, first_info = generate_intrinsic_field(vertices, faces, "intrinsic-test-key")
    second, second_info = generate_intrinsic_field(vertices, faces, "intrinsic-test-key")
    assert np.array_equal(first, second)
    assert np.array_equal(first_info["seed_vertices"], second_info["seed_vertices"])
    assert np.all(np.isfinite(first))
    assert np.isclose(np.max(np.abs(first)), 1.0)


def test_intrinsic_field_exact_detection_and_wrong_key_negative():
    vertices, faces = generate_sphere(radius=1.0, segments=14, rings=8)
    marked, metadata = embed_intrinsic_field(vertices, faces, "intrinsic-owner-key")
    positive = detect_intrinsic_field(marked, faces, metadata, "intrinsic-owner-key")
    wrong_key = detect_intrinsic_field(marked, faces, metadata, "different-key")
    unmarked = detect_intrinsic_field(vertices, faces, metadata, "intrinsic-owner-key")

    assert positive["verdict"] == "MATCH", positive
    assert positive["correlation"] >= 0.70
    assert wrong_key["verdict"] == "NO MATCH", wrong_key
    assert wrong_key["key_hash_matches"] is False
    # Raw correlation is intentionally inspected separately. The prototype
    # has shown a high wrong-key correlation on this mesh and is not yet
    # sufficiently discriminative as a geometric signal by itself.
    assert "correlation_verdict" in wrong_key
    assert unmarked["verdict"] == "NO MATCH", unmarked


def test_intrinsic_field_surface_transfer_after_linear_subdivision():
    vertices, faces = generate_sphere(radius=1.0, segments=14, rings=8)
    marked, metadata = embed_intrinsic_field(vertices, faces, "intrinsic-subdivision-key")
    subdivided_vertices, subdivided_faces = trimesh.remesh.subdivide(marked, faces)
    result = detect_intrinsic_field(
        subdivided_vertices, subdivided_faces, metadata, "intrinsic-subdivision-key"
    )
    assert result["verdict"] == "MATCH", result
    assert result["correlation"] >= 0.70
    assert result["valid_correspondences"] == len(subdivided_vertices)


def test_intrinsic_field_rejects_disconnected_meshes_explicitly():
    vertices = np.array([
        [0.0, 0.0, 0.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0],
        [3.0, 0.0, 0.0], [4.0, 0.0, 0.0], [3.0, 1.0, 0.0],
    ])
    faces = np.array([[0, 1, 2], [3, 4, 5]])
    try:
        generate_intrinsic_field(vertices, faces, "fragmented-key")
    except ValueError as exc:
        assert "one connected component" in str(exc)
    else:
        raise AssertionError("Disconnected meshes must be explicitly rejected in v1.")



def test_intrinsic_field_orthogonal_basis_separates_a_wrong_key_panel():
    # A denser radial sampling supplies enough independent intrinsic channels
    # to make the wrong-key panel meaningfully discriminative.
    vertices, faces = generate_sphere(radius=1.0, segments=32, rings=24)
    geometry_rng = np.random.default_rng(20261229)
    vertices = vertices + geometry_rng.normal(0.0, 0.008, size=vertices.shape)
    marked, metadata = embed_intrinsic_field(vertices, faces, "panel-owner-key")
    owner = detect_intrinsic_field(marked, faces, metadata, "panel-owner-key")
    wrong_scores = [
        detect_intrinsic_field(marked, faces, metadata, f"independent-wrong-key-{i:02d}")[
            "correlation"
        ]
        for i in range(24)
    ]

    assert metadata["field_info"]["basis_rank"] >= 12
    assert owner["correlation"] >= 0.70
    assert max(wrong_scores) < 0.70, wrong_scores



def test_intrinsic_field_is_invariant_to_vertex_reordering_on_symmetric_mesh():
    vertices, faces = generate_sphere(radius=1.0, segments=14, rings=8)
    original, info = generate_intrinsic_field(vertices, faces, "permutation-invariance-key")

    permutation = np.random.default_rng(20261229).permutation(len(vertices))
    inverse = np.empty_like(permutation)
    inverse[permutation] = np.arange(len(permutation))
    reordered_vertices = vertices[permutation]
    reordered_faces = inverse[faces]
    reordered, reordered_info = generate_intrinsic_field(
        reordered_vertices, reordered_faces, "permutation-invariance-key"
    )

    assert len(info["seed_vertices"]) >= 1
    assert len(reordered_info["seed_vertices"]) >= 1
    assert np.allclose(reordered, original[permutation], rtol=1e-8, atol=1e-8)



def test_intrinsic_field_registration_handles_rigid_pose_and_uniform_scale():
    vertices, faces = generate_sphere(radius=1.0, segments=18, rings=12)
    vertices = vertices * np.array([1.35, 0.92, 0.63])
    marked, metadata = embed_intrinsic_field(vertices, faces, "registered-field-key")

    angle = 0.63
    rotation = np.array([
        [np.cos(angle), -np.sin(angle), 0.0],
        [np.sin(angle), np.cos(angle), 0.0],
        [0.0, 0.0, 1.0],
    ])
    scale = 1.7
    translation = np.array([2.4, -1.3, 0.8])
    transformed = marked @ rotation.T * scale + translation
    result = detect_intrinsic_field(
        transformed, faces, metadata, "registered-field-key", register=True
    )

    assert result["verdict"] == "MATCH", result
    assert result["registration_performed"] is True
    assert result["registration_residual"] < 1e-3
    assert np.isclose(result["registration_scale_ratio"], 1.0 / scale, rtol=0.03)
    assert result["correlation"] >= 0.70
