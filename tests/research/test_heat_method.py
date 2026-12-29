import numpy as np
import pytest
import trimesh

from research.topology_resilient.heat_method import compute_heat_distance


def test_heat_distance_approximates_sphere_geodesic():
    mesh = trimesh.creation.icosphere(subdivisions=3, radius=1.0)
    distance = compute_heat_distance(mesh.vertices, mesh.faces, [0])
    exact = np.arccos(np.clip(mesh.vertices @ mesh.vertices[0], -1.0, 1.0))
    assert np.corrcoef(distance, exact)[0, 1] > 0.999
    assert np.max(np.abs(distance - exact)) < 0.06
    assert distance[0] == pytest.approx(0.0, abs=1e-10)


def test_heat_distance_is_stable_at_original_vertices_after_subdivision():
    mesh = trimesh.creation.icosphere(subdivisions=2, radius=1.0)
    original = compute_heat_distance(mesh.vertices, mesh.faces, [0])
    refined_vertices, refined_faces = trimesh.remesh.subdivide(
        mesh.vertices, mesh.faces
    )
    refined = compute_heat_distance(refined_vertices, refined_faces, [0])
    assert np.corrcoef(original, refined[:len(original)])[0, 1] > 0.999
    assert np.sqrt(np.mean((original - refined[:len(original)]) ** 2)) < 0.025


def test_heat_distance_is_invariant_to_vertex_reordering():
    mesh = trimesh.creation.icosphere(subdivisions=2, radius=1.0)
    original = compute_heat_distance(mesh.vertices, mesh.faces, [0, 12])
    permutation = np.random.default_rng(20261229).permutation(len(mesh.vertices))
    inverse = np.empty_like(permutation)
    inverse[permutation] = np.arange(len(permutation))
    reordered = compute_heat_distance(
        mesh.vertices[permutation], inverse[mesh.faces], inverse[[0, 12]]
    )
    assert np.allclose(reordered, original[permutation], rtol=1e-9, atol=1e-9)


def test_heat_distance_rejects_disconnected_meshes():
    vertices = np.array([
        [0., 0., 0.], [1., 0., 0.], [0., 1., 0.],
        [3., 0., 0.], [4., 0., 0.], [3., 1., 0.],
    ])
    faces = np.array([[0, 1, 2], [3, 4, 5]])
    with pytest.raises(ValueError, match="one connected component"):
        compute_heat_distance(vertices, faces, [0])


def test_heat_distance_rejects_degenerate_triangles():
    vertices = np.array([
        [0., 0., 0.], [1., 0., 0.], [2., 0., 0.]
    ])
    faces = np.array([[0, 1, 2]])
    with pytest.raises(ValueError, match="degenerate"):
        compute_heat_distance(vertices, faces, [0])


def test_heat_distance_scales_linearly_with_geometry():
    mesh = trimesh.creation.icosphere(subdivisions=2, radius=1.0)
    original = compute_heat_distance(mesh.vertices, mesh.faces, [0])
    scale = 3.7
    scaled = compute_heat_distance(mesh.vertices * scale, mesh.faces, [0])
    assert np.allclose(scaled, original * scale, rtol=1e-8, atol=1e-8)


def test_heat_distance_uses_mesh_connectivity_not_cotangent_weight_graph():
    # The shared diagonal has a zero summed cotangent weight in this square.
    # It remains a valid topological edge and must not trigger rejection.
    vertices = np.array([
        [0., 0., 0.], [1., 0., 0.],
        [1., 1., 0.], [0., 1., 0.],
    ])
    faces = np.array([[0, 1, 2], [0, 2, 3]])
    distance = compute_heat_distance(vertices, faces, [0])
    assert np.isfinite(distance).all()
    assert distance[0] == pytest.approx(0.0, abs=1e-10)
    assert np.max(distance) > 0.0


def test_heat_distance_accepts_distributed_source_density():
    mesh = trimesh.creation.icosphere(subdivisions=2, radius=1.0)
    weights = np.zeros(len(mesh.vertices))
    weights[[0, 12, 24]] = [0.2, 0.3, 0.5]
    distance = compute_heat_distance(mesh.vertices, mesh.faces, source_weights=weights)
    assert np.isfinite(distance).all()
    assert np.min(distance) == pytest.approx(0.0, abs=1e-10)


def test_heat_distance_rejects_invalid_source_weights():
    mesh = trimesh.creation.icosphere(subdivisions=1, radius=1.0)
    weights = np.zeros(len(mesh.vertices))
    with pytest.raises(ValueError, match="positive total"):
        compute_heat_distance(mesh.vertices, mesh.faces, source_weights=weights)
