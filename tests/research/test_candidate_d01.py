import numpy as np
import pytest
import trimesh
from scipy.spatial.transform import Rotation

from research.topology_resilient.intrinsic_delaunay import (
    compute_heat_distance_intrinsic_delaunay,
    intrinsic_delaunay_triangulation,
)
from research.topology_resilient.candidate_d01 import (
    compute_heat_descriptor_d01,
    compare_heat_descriptors_registered_d01,
)


def test_intrinsic_delaunay_flips_a_non_delaunay_edge():
    vertices = np.array([
        [0., 0., 0.], [2., 0., 0.], [.5, .2, 0.], [1.5, -.2, 0.],
    ])
    faces = np.array([[0, 1, 2], [1, 0, 3]])
    flipped, lengths, count = intrinsic_delaunay_triangulation(vertices, faces)
    assert count == 1
    assert (2, 3) in lengths and (0, 1) not in lengths
    assert set(map(tuple, flipped)) == {(2, 3, 1), (3, 2, 0)}


def test_intrinsic_delaunay_heat_distance_approximates_sphere_geodesic():
    mesh = trimesh.creation.icosphere(subdivisions=3, radius=1.0)
    distance = compute_heat_distance_intrinsic_delaunay(mesh.vertices, mesh.faces, [0])
    exact = np.arccos(np.clip(mesh.vertices @ mesh.vertices[0], -1., 1.))
    assert np.corrcoef(distance, exact)[0, 1] > .999
    assert np.max(np.abs(distance - exact)) < .07


def test_intrinsic_delaunay_distance_is_vertex_permutation_invariant():
    mesh = trimesh.creation.icosphere(subdivisions=2, radius=1.0)
    original = compute_heat_distance_intrinsic_delaunay(mesh.vertices, mesh.faces, [0, 12])
    p = np.random.default_rng(20261230).permutation(len(mesh.vertices))
    inverse = np.empty_like(p)
    inverse[p] = np.arange(len(p))
    reordered = compute_heat_distance_intrinsic_delaunay(
        mesh.vertices[p], inverse[mesh.faces], inverse[[0, 12]]
    )
    assert np.allclose(reordered, original[p], rtol=1e-8, atol=1e-8)


def test_d01_operator_descriptors_agree_on_same_surface():
    mesh = trimesh.creation.icosphere(subdivisions=2, radius=1.0)
    mesh.vertices *= [1.0, .8, .55]
    cot = compute_heat_descriptor_d01(mesh.vertices, mesh.faces, operator="cotangent")
    intrinsic = compute_heat_descriptor_d01(mesh.vertices, mesh.faces, operator="intrinsic_delaunay")
    assert np.corrcoef(cot, intrinsic)[0, 1] > .999


def test_pca_registration_recovers_known_pose_without_descriptor_pose_selection():
    mesh = trimesh.creation.icosphere(subdivisions=3, radius=1.0)
    mesh.vertices *= [1.0, .72, .43]
    field = compute_heat_descriptor_d01(mesh.vertices, mesh.faces)
    rotation = Rotation.from_rotvec(np.array([.7, -.3, .9])).as_matrix()
    posed = mesh.vertices @ rotation.T * 1.7 + np.array([3., -4., 2.])
    result = compare_heat_descriptors_registered_d01(
        mesh.vertices, mesh.faces, field, posed, mesh.faces, field,
        sample_count=500, seed=41, max_projection_distance_over_mean_edge=.03,
        registration_method="pca", max_registration_samples=500,
    )
    assert result["registration_hypothesis_count"] == 4
    best = min(result["hypotheses"], key=lambda x: x["registration_residual_normalized"])
    assert best["registration_residual_normalized"] < 1e-8
    assert best["sufficient_bidirectional_coverage"]
    assert best["conservative_descriptor_correlation"] > .999


def test_quadric_decimation_produces_valid_triangular_mesh():
    pytest.importorskip("vtk")
    from research.topology_resilient.remeshing import quadric_decimate
    mesh = trimesh.creation.icosphere(subdivisions=2, radius=1.0)
    vertices, faces = quadric_decimate(mesh.vertices, mesh.faces, target_reduction=.35)
    assert len(vertices) < len(mesh.vertices) and len(faces) < len(mesh.faces)
    assert faces.ndim == 2 and faces.shape[1] == 3
    assert np.isfinite(vertices).all() and faces.max() < len(vertices)
