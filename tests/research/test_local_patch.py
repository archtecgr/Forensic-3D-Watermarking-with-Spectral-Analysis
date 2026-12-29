import numpy as np
import trimesh

from generate_test_mesh import generate_sphere
from research.topology_resilient.local_patch import (
    detect_local_patch_signature,
    embed_local_patch_signature,
    generate_local_patch_field,
)


def test_local_patch_field_is_deterministic_and_has_multiple_anchors():
    vertices, faces = generate_sphere(radius=1.0, segments=14, rings=8)
    first, info_a = generate_local_patch_field(vertices, faces, "local-patch-key")
    second, info_b = generate_local_patch_field(vertices, faces, "local-patch-key")

    assert np.array_equal(first, second)
    assert np.array_equal(info_a["anchor_set_sizes"], info_b["anchor_set_sizes"])
    assert info_a["anchor_count"] == 8
    assert info_a["basis_rank"] >= 2
    assert np.all(np.isfinite(first))
    assert np.isclose(np.max(np.abs(first)), 1.0)


def test_local_patch_exact_detection_and_negative_controls():
    vertices, faces = generate_sphere(radius=1.0, segments=14, rings=8)
    vertices = vertices * np.array([1.3, 0.9, 0.7])
    marked, metadata = embed_local_patch_signature(
        vertices, faces, "local-patch-owner-key"
    )
    positive = detect_local_patch_signature(
        marked, faces, metadata, "local-patch-owner-key"
    )
    wrong_key = detect_local_patch_signature(
        marked, faces, metadata, "independent-wrong-key"
    )
    unmarked = detect_local_patch_signature(
        vertices, faces, metadata, "local-patch-owner-key"
    )

    assert positive["verdict"] == "MATCH", positive
    assert positive["correlation"] >= 0.70
    assert wrong_key["verdict"] == "NO MATCH", wrong_key
    assert wrong_key["key_hash_matches"] is False
    assert unmarked["verdict"] == "NO MATCH", unmarked


def test_local_patch_surface_transfer_after_linear_subdivision():
    vertices, faces = generate_sphere(radius=1.0, segments=14, rings=8)
    vertices = vertices * np.array([1.25, 0.95, 0.72])
    marked, metadata = embed_local_patch_signature(
        vertices, faces, "local-patch-subdivision-key"
    )
    subdivided_vertices, subdivided_faces = trimesh.remesh.subdivide(marked, faces)
    result = detect_local_patch_signature(
        subdivided_vertices,
        subdivided_faces,
        metadata,
        "local-patch-subdivision-key",
    )
    assert result["verdict"] == "MATCH", result
    assert result["correlation"] >= 0.70


def test_local_patch_rejects_disconnected_meshes_explicitly():
    vertices = np.array([
        [0.0, 0.0, 0.0], [1.0, 0.0, 0.0], [0.0, 1.0, 0.0],
        [3.0, 0.0, 0.0], [4.0, 0.0, 0.0], [3.0, 1.0, 0.0],
    ])
    faces = np.array([[0, 1, 2], [3, 4, 5]])
    try:
        generate_local_patch_field(vertices, faces, "fragmented-local-patch")
    except ValueError as exc:
        assert "one connected component" in str(exc)
    else:
        raise AssertionError("Disconnected meshes must be explicitly rejected.")


def test_local_patch_field_is_invariant_to_vertex_reordering_on_symmetric_mesh():
    vertices, faces = generate_sphere(radius=1.0, segments=14, rings=8)
    original, _ = generate_local_patch_field(vertices, faces, "patch-permutation-key")
    permutation = np.random.default_rng(20261229).permutation(len(vertices))
    inverse = np.empty_like(permutation)
    inverse[permutation] = np.arange(len(permutation))
    reordered, _ = generate_local_patch_field(
        vertices[permutation], inverse[faces], "patch-permutation-key"
    )
    assert np.allclose(reordered, original[permutation], rtol=1e-8, atol=1e-8)



def test_local_patch_signature_separates_a_wrong_key_panel():
    vertices, faces = generate_sphere(radius=1.0, segments=18, rings=12)
    vertices = vertices * np.array([1.3, 0.9, 0.7])
    vertices += np.random.default_rng(20261229).normal(
        0.0, 0.004, size=vertices.shape
    )
    marked, metadata = embed_local_patch_signature(
        vertices, faces, "local-patch-panel-owner"
    )
    owner = detect_local_patch_signature(
        marked, faces, metadata, "local-patch-panel-owner"
    )
    wrong_scores = [
        detect_local_patch_signature(
            marked, faces, metadata, f"local-patch-wrong-key-{i:02d}"
        )["correlation"]
        for i in range(24)
    ]

    assert owner["correlation"] >= 0.70
    assert max(wrong_scores) < 0.70, wrong_scores
