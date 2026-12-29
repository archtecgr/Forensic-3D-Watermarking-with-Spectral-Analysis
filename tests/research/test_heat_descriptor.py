import numpy as np
import pytest
import trimesh

from research.topology_resilient.heat_descriptor import (
    pca_extremal_source_weights,
    compute_heat_descriptor,
    compare_heat_descriptors,
)


def _ellipsoid():
    mesh = trimesh.creation.icosphere(subdivisions=2, radius=1.0)
    mesh.vertices *= [1.0, 0.8, 0.55]
    return mesh


def test_pca_source_weights_are_area_normalized_and_scale_invariant():
    mesh = _ellipsoid()
    weights = pca_extremal_source_weights(mesh.vertices, mesh.faces)
    scaled = pca_extremal_source_weights(mesh.vertices * 4.2, mesh.faces)
    assert np.isclose(weights.sum(), 1.0)
    assert np.all(weights >= 0)
    assert np.allclose(weights, scaled, rtol=1e-8, atol=1e-10)


def test_descriptor_is_vertex_permutation_invariant():
    mesh = _ellipsoid()
    field = compute_heat_descriptor(mesh.vertices, mesh.faces)
    permutation = np.random.default_rng(42).permutation(len(mesh.vertices))
    inverse = np.empty_like(permutation)
    inverse[permutation] = np.arange(len(permutation))
    reordered = compute_heat_descriptor(
        mesh.vertices[permutation], inverse[mesh.faces]
    )
    assert np.allclose(reordered, field[permutation], rtol=1e-8, atol=1e-8)


def test_descriptor_transfer_after_subdivision():
    mesh = _ellipsoid()
    reference = compute_heat_descriptor(mesh.vertices, mesh.faces)
    vertices, faces = trimesh.remesh.subdivide(mesh.vertices, mesh.faces)
    candidate = compute_heat_descriptor(vertices, faces)
    result = compare_heat_descriptors(
        mesh.vertices, mesh.faces, reference, vertices, faces, candidate,
        sample_count=1000, seed=12,
    )
    assert result["sufficient_bidirectional_coverage"]
    assert result["conservative_descriptor_correlation"] > 0.90


def test_descriptor_transfer_under_small_coordinate_noise():
    mesh = _ellipsoid()
    reference = compute_heat_descriptor(mesh.vertices, mesh.faces)
    mean_edge = float(np.mean(mesh.edges_unique_length))
    noise = np.random.default_rng(12).normal(size=mesh.vertices.shape) * 0.001 * mean_edge
    vertices = mesh.vertices + noise
    candidate = compute_heat_descriptor(vertices, mesh.faces)
    result = compare_heat_descriptors(
        mesh.vertices, mesh.faces, reference, vertices, mesh.faces, candidate,
        sample_count=1000, seed=13,
        max_projection_distance_over_mean_edge=0.1,
    )
    assert result["sufficient_bidirectional_coverage"]
    assert result["conservative_descriptor_correlation"] > 0.90


def test_partial_overlap_is_reported_as_insufficient_coverage():
    mesh = _ellipsoid()
    reference = compute_heat_descriptor(mesh.vertices, mesh.faces, bandwidth_fraction=0.08)
    face_ids = np.flatnonzero(mesh.triangles_center[:, 0] < 0.0)
    cropped = mesh.submesh([face_ids], append=True, repair=False)
    candidate = compute_heat_descriptor(
        cropped.vertices, cropped.faces, bandwidth_fraction=0.08
    )
    result = compare_heat_descriptors(
        mesh.vertices, mesh.faces, reference,
        cropped.vertices, cropped.faces, candidate,
        sample_count=1000, seed=14,
        max_projection_distance_over_mean_edge=0.02,
    )
    assert result["reference_to_candidate_coverage"] < 0.99
    assert result["conservative_descriptor_correlation"] is None


def test_descriptor_is_rotation_invariant_when_pca_spectrum_is_distinct():
    mesh = _ellipsoid()
    original = compute_heat_descriptor(mesh.vertices, mesh.faces)
    rotation = trimesh.transformations.quaternion_matrix(
        np.random.default_rng(7).normal(size=4)
    )[:3, :3]
    rotated = compute_heat_descriptor(mesh.vertices @ rotation.T, mesh.faces)
    assert np.corrcoef(original, rotated)[0, 1] > 0.999999


def test_pca_anchor_rejects_ambiguous_spherical_frame():
    sphere = trimesh.creation.icosphere(subdivisions=2, radius=1.0)
    with pytest.raises(ValueError, match="PCA anchor frame is ambiguous"):
        pca_extremal_source_weights(sphere.vertices, sphere.faces)
