"""Optional research remeshing adapters; not imported by production code."""
from __future__ import annotations

import numpy as np


def quadric_decimate(vertices, faces, *, target_reduction=0.5):
    """Apply VTK's quadric-error edge-collapse decimator.

    This is an independent topology-changing baseline, distinct from the
    custom vertex-cluster decimator in the D0 pilot. VTK is an optional research
    dependency and is imported lazily.
    """
    if not np.isfinite(target_reduction) or not 0.0 < target_reduction < 1.0:
        raise ValueError("target_reduction must be strictly between zero and one.")
    V = np.asarray(vertices, dtype=np.float64)
    F = np.asarray(faces, dtype=np.int64)
    if V.ndim != 2 or V.shape[1] != 3 or len(V) < 3 or not np.isfinite(V).all():
        raise ValueError("vertices must be a finite (n, 3) array.")
    if F.ndim != 2 or F.shape[1] != 3 or not len(F):
        raise ValueError("faces must be a non-empty (m, 3) array.")
    if F.min() < 0 or F.max() >= len(V):
        raise ValueError("faces contain an out-of-range vertex index.")

    try:
        import vtk
        from vtk.util.numpy_support import numpy_to_vtk, numpy_to_vtkIdTypeArray, vtk_to_numpy
    except ImportError as exc:
        raise ImportError("quadric_decimate requires the optional 'vtk' package.") from exc

    points = vtk.vtkPoints()
    points.SetData(numpy_to_vtk(V, deep=True))
    offsets = np.arange(0, 3 * len(F) + 1, 3, dtype=np.int64)
    connectivity = np.ascontiguousarray(F.reshape(-1), dtype=np.int64)
    cells = vtk.vtkCellArray()
    cells.SetData(
        numpy_to_vtkIdTypeArray(offsets, deep=True),
        numpy_to_vtkIdTypeArray(connectivity, deep=True),
    )
    polydata = vtk.vtkPolyData()
    polydata.SetPoints(points)
    polydata.SetPolys(cells)

    decimator = vtk.vtkQuadricDecimation()
    decimator.SetInputData(polydata)
    decimator.SetTargetReduction(float(target_reduction))
    decimator.Update()
    output = decimator.GetOutput()
    if output.GetNumberOfPoints() < 3 or output.GetNumberOfPolys() < 1:
        raise RuntimeError("VTK quadric decimation produced an empty surface.")

    out_vertices = vtk_to_numpy(output.GetPoints().GetData()).astype(np.float64, copy=True)
    poly_cells = output.GetPolys()
    out_offsets = vtk_to_numpy(poly_cells.GetOffsetsArray()).astype(np.int64, copy=False)
    out_connectivity = vtk_to_numpy(poly_cells.GetConnectivityArray()).astype(np.int64, copy=False)
    if np.any(np.diff(out_offsets) != 3):
        raise RuntimeError("VTK quadric decimation returned non-triangular polygons.")
    out_faces = out_connectivity.reshape(-1, 3).copy()
    if not np.isfinite(out_vertices).all():
        raise RuntimeError("VTK quadric decimation returned non-finite vertices.")
    return out_vertices, out_faces
