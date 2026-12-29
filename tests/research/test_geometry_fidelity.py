import numpy as np
import trimesh

from benchmarks.geometry_fidelity import measure_geometric_fidelity

def test_identical_mesh_has_zero_geometric_change_and_deterministic_metrics():
    mesh = trimesh.creation.icosphere(subdivisions=2, radius=1.0)
    vertices, faces = mesh.vertices, mesh.faces
    first = measure_geometric_fidelity(
        vertices, faces, vertices.copy(), faces.copy(), sample_count=1200, seed=7
    )
    second = measure_geometric_fidelity(
        vertices, faces, vertices.copy(), faces.copy(), sample_count=1200, seed=7
    )

    assert first == second
    assert first["geometry_same_indexed_topology"] is True
    assert first["rms_normal_displacement"] == 0.0
    assert first["max_abs_normal_displacement"] == 0.0
    assert first["symmetric_surface_distance_rms"] < 1e-12
    assert first["surface_area_relative_change"] == 0.0
    assert first["volume_relative_change"] == 0.0
    assert first["volume_metric_available"] is True
    assert first["normal_deviation_p95_degrees"] < 1e-5


def test_planar_normal_offset_is_measured_and_open_mesh_volume_is_unavailable():
    vertices = np.array([
        [0.0, 0.0, 0.0],
        [1.0, 0.0, 0.0],
        [1.0, 1.0, 0.0],
        [0.0, 1.0, 0.0],
    ])
    faces = np.array([[0, 1, 2], [0, 2, 3]])
    marked = vertices + np.array([0.0, 0.0, 0.01])

    result = measure_geometric_fidelity(
        vertices, faces, marked, faces, sample_count=1500, seed=11
    )

    assert np.isclose(result["rms_normal_displacement"], 0.01)
    assert np.isclose(result["max_abs_normal_displacement"], 0.01)
    assert np.isclose(
        result["rms_normal_displacement_over_mean_edge"],
        0.01 / result["geometry_reference_mean_edge_length"],
    )
    assert np.isclose(result["surface_area_relative_change"], 0.0, atol=1e-12)
    assert np.isclose(result["symmetric_surface_distance_rms"], 0.01, atol=2e-3)
    assert result["volume_relative_change"] is None
    assert result["volume_metric_available"] is False


def test_uniform_scale_reports_expected_area_and_watertight_volume_change():
    mesh = trimesh.creation.icosphere(subdivisions=2, radius=1.0)
    vertices, faces = mesh.vertices, mesh.faces
    scale = 1.1
    result = measure_geometric_fidelity(
        vertices, faces, vertices * scale, faces, sample_count=1500, seed=13
    )

    assert np.isclose(result["surface_area_relative_change"], scale ** 2 - 1.0)
    assert np.isclose(result["volume_relative_change"], scale ** 3 - 1.0)
    assert result["volume_metric_available"] is True


def test_changed_tessellation_uses_surface_metrics_without_vertex_correspondence():
    mesh = trimesh.creation.icosphere(subdivisions=2, radius=1.0)
    vertices, faces = mesh.vertices, mesh.faces
    subdivided_vertices, subdivided_faces = trimesh.remesh.subdivide(
        vertices, faces
    )

    result = measure_geometric_fidelity(
        vertices, faces, subdivided_vertices, subdivided_faces,
        sample_count=1800, seed=17,
    )

    assert result["geometry_same_indexed_topology"] is False
    assert result["rms_normal_displacement"] is None
    assert result["symmetric_surface_distance_rms_over_mean_edge"] < 0.01
    assert result["surface_area_relative_change"] < 1e-10
    assert result["volume_relative_change"] is not None


def test_invalid_sample_count_is_rejected():
    mesh = trimesh.creation.icosphere(subdivisions=1, radius=1.0)
    vertices, faces = mesh.vertices, mesh.faces
    try:
        measure_geometric_fidelity(
            vertices, faces, vertices, faces, sample_count=10
        )
    except ValueError as exc:
        assert "sample_count" in str(exc)
    else:
        raise AssertionError("A sample count below 100 must be rejected.")
