import numpy as np
import trimesh

from generate_test_mesh import generate_sphere
from research.topology_resilient.hybrid_watermark import (
    detect_hybrid_watermark,
    embed_hybrid_watermark,
)


def test_hybrid_watermark_exact_detection_and_channel_separation():
    vertices, faces = generate_sphere(radius=1.0, segments=14, rings=8)
    vertices = vertices * np.array([1.3, 0.9, 0.7])
    marked, metadata = embed_hybrid_watermark(
        vertices, faces, "hybrid-owner-key", num_coefficients=8
    )
    result = detect_hybrid_watermark(
        marked, faces, metadata, "hybrid-owner-key"
    )

    assert result["verdict"] == "MATCH", result
    assert result["spectral_correlation"] >= 0.70
    assert result["patch_correlation"] >= 0.70
    assert result["combined_correlation"] >= 0.70
    assert result["key_hash_matches"] is True
    assert metadata["spectral_patch_inner_product"] < 1e-8
    assert result["threshold_comparable"] is False


def test_hybrid_watermark_wrong_key_and_unmarked_controls():
    vertices, faces = generate_sphere(radius=1.0, segments=14, rings=8)
    vertices = vertices * np.array([1.25, 0.95, 0.72])
    marked, metadata = embed_hybrid_watermark(
        vertices, faces, "hybrid-negative-key", num_coefficients=8
    )
    wrong_key = detect_hybrid_watermark(
        marked, faces, metadata, "different-hybrid-key"
    )
    unmarked = detect_hybrid_watermark(
        vertices, faces, metadata, "hybrid-negative-key"
    )

    assert wrong_key["verdict"] == "NO MATCH", wrong_key
    assert wrong_key["key_hash_matches"] is False
    assert unmarked["verdict"] == "NO MATCH", unmarked
    assert unmarked["combined_correlation"] < 0.70


def test_hybrid_watermark_returns_inconclusive_for_changed_topology():
    vertices, faces = generate_sphere(radius=1.0, segments=14, rings=8)
    vertices = vertices * np.array([1.3, 0.9, 0.7])
    marked, metadata = embed_hybrid_watermark(
        vertices, faces, "hybrid-topology-key", num_coefficients=8
    )
    subdivided_vertices, subdivided_faces = trimesh.remesh.subdivide(marked, faces)
    result = detect_hybrid_watermark(
        subdivided_vertices, subdivided_faces, metadata, "hybrid-topology-key"
    )
    assert result["verdict"] == "INCONCLUSIVE"



def test_hybrid_watermark_wrong_key_panel_raw_scores_remain_below_comparator():
    vertices, faces = generate_sphere(radius=1.0, segments=16, rings=10)
    vertices = vertices * np.array([1.3, 0.9, 0.7])
    vertices += np.random.default_rng(20261229).normal(
        0.0, 0.003, size=vertices.shape
    )
    marked, metadata = embed_hybrid_watermark(
        vertices, faces, "hybrid-panel-owner", num_coefficients=8
    )
    results = [
        detect_hybrid_watermark(
            marked, faces, metadata, f"hybrid-independent-wrong-{i:02d}"
        )
        for i in range(24)
    ]

    assert all(result["verdict"] == "NO MATCH" for result in results)
    assert max(result["spectral_correlation"] for result in results) < 0.70
    assert max(result["patch_correlation"] for result in results) < 0.70
    assert max(result["combined_correlation"] for result in results) < 0.70
