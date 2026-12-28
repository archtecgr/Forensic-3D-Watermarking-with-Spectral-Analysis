import numpy as np

from benchmarks.run_topology_robustness import cluster_decimate, clean_mesh, as_mesh


def tetrahedron():
    vertices = np.array([
        [1.0, 1.0, 1.0], [-1.0, -1.0, 1.0],
        [-1.0, 1.0, -1.0], [1.0, -1.0, -1.0],
    ])
    faces = np.array([[0, 2, 1], [0, 1, 3], [0, 3, 2], [1, 2, 3]])
    return vertices, faces


def test_vertex_cluster_decimation_returns_valid_triangle_mesh():
    vertices, faces = tetrahedron()
    reduced_vertices, reduced_faces = cluster_decimate(vertices, faces, 0.25)
    assert reduced_vertices.ndim == 2 and reduced_vertices.shape[1] == 3
    assert reduced_faces.ndim == 2 and reduced_faces.shape[1] == 3
    assert len(reduced_faces) > 0
    assert reduced_faces.min() >= 0
    assert reduced_faces.max() < len(reduced_vertices)


def test_mesh_cleanup_removes_degenerate_faces_and_unreferenced_vertices():
    vertices, faces = tetrahedron()
    vertices = np.vstack((vertices, [10.0, 10.0, 10.0]))
    faces = np.vstack((faces, [0, 0, 1]))
    cleaned_vertices, cleaned_faces = clean_mesh(as_mesh(vertices, faces))
    assert len(cleaned_vertices) == 4
    assert len(cleaned_faces) == 4
