"""Mesh file I/O for triangulated OBJ and STL (ASCII and binary)."""
from __future__ import annotations

import struct
from pathlib import Path
import numpy as np


def _validate_mesh(vertices, faces):
    vertices = np.asarray(vertices, dtype=np.float64)
    faces = np.asarray(faces, dtype=np.int64)
    if vertices.ndim != 2 or vertices.shape[1] != 3 or len(vertices) < 3:
        raise ValueError("Mesh must contain at least three 3D vertices.")
    if faces.ndim != 2 or faces.shape[1] != 3 or len(faces) < 1:
        raise ValueError("Mesh must contain triangular faces.")
    if not np.isfinite(vertices).all():
        raise ValueError("Mesh contains non-finite vertex coordinates.")
    if faces.min() < 0 or faces.max() >= len(vertices):
        raise ValueError("Mesh face index is outside the vertex array.")
    if np.any((faces[:, 0] == faces[:, 1]) | (faces[:, 1] == faces[:, 2]) | (faces[:, 0] == faces[:, 2])):
        raise ValueError("Mesh contains faces with repeated vertex indices.")
    return vertices, faces


def load_mesh(filepath: str):
    path = Path(filepath)
    ext = path.suffix.lower()
    if ext == ".obj":
        return _load_obj(path)
    if ext == ".stl":
        return _load_stl(path)
    raise ValueError(f"Unsupported file format: {ext}. Use .obj or .stl.")


def save_mesh(filepath: str, vertices, faces):
    vertices, faces = _validate_mesh(vertices, faces)
    path = Path(filepath)
    if path.suffix.lower() == ".obj":
        _save_obj(path, vertices, faces)
    elif path.suffix.lower() == ".stl":
        _save_stl_binary(path, vertices, faces)
    else:
        raise ValueError(f"Unsupported file format: {path.suffix}. Use .obj or .stl.")


def _load_obj(path: Path):
    vertices, faces = [], []
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line_number, raw in enumerate(stream, 1):
            line = raw.partition("#")[0].strip()
            if not line:
                continue
            fields = line.split()
            if fields[0] == "v":
                if len(fields) < 4:
                    raise ValueError(f"OBJ line {line_number}: vertex requires x, y, z.")
                vertices.append([float(fields[1]), float(fields[2]), float(fields[3])])
            elif fields[0] == "f":
                if len(fields) < 4:
                    raise ValueError(f"OBJ line {line_number}: face requires at least three vertices.")
                polygon = []
                for token in fields[1:]:
                    raw_index = token.split("/", 1)[0]
                    if not raw_index:
                        raise ValueError(f"OBJ line {line_number}: missing vertex index.")
                    index = int(raw_index)
                    if index == 0:
                        raise ValueError(f"OBJ line {line_number}: OBJ indices are never zero.")
                    resolved = index - 1 if index > 0 else len(vertices) + index
                    if resolved < 0 or resolved >= len(vertices):
                        raise ValueError(f"OBJ line {line_number}: vertex index out of range.")
                    polygon.append(resolved)
                # Fan triangulation is valid for convex polygons; concave polygons
                # should be triangulated by a geometry library before importing.
                for i in range(1, len(polygon) - 1):
                    faces.append([polygon[0], polygon[i], polygon[i + 1]])
    return _validate_mesh(vertices, faces)


def _save_obj(path: Path, vertices, faces):
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write("# Geometry-only export; materials, UVs and normals are not preserved.\n")
        for vertex in vertices:
            stream.write(f"v {vertex[0]:.10f} {vertex[1]:.10f} {vertex[2]:.10f}\n")
        for face in faces:
            stream.write(f"f {face[0]+1} {face[1]+1} {face[2]+1}\n")


def _is_binary_stl(path: Path):
    size = path.stat().st_size
    if size < 84:
        return False
    with path.open("rb") as stream:
        stream.seek(80)
        raw = stream.read(4)
    return len(raw) == 4 and size == 84 + struct.unpack("<I", raw)[0] * 50


def _load_stl(path: Path):
    return _load_stl_binary(path) if _is_binary_stl(path) else _load_stl_ascii(path)


def _load_stl_ascii(path: Path):
    triangles, current = [], []
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            fields = line.strip().split()
            if fields and fields[0].lower() == "vertex":
                if len(fields) != 4:
                    raise ValueError("Malformed ASCII STL vertex.")
                current.append([float(x) for x in fields[1:]])
            elif fields and fields[0].lower() == "endloop":
                if len(current) != 3:
                    raise ValueError("Malformed ASCII STL facet: expected three vertices.")
                triangles.append(current)
                current = []
    if not triangles:
        raise ValueError("No facets found in STL file.")
    vertices = np.asarray(triangles, dtype=np.float64).reshape(-1, 3)
    faces = np.arange(len(vertices), dtype=np.int64).reshape(-1, 3)
    return _deduplicate_stl_vertices(vertices, faces)


def _load_stl_binary(path: Path):
    vertices, faces = [], []
    with path.open("rb") as stream:
        stream.read(80)
        raw = stream.read(4)
        if len(raw) != 4:
            raise ValueError("Truncated binary STL header.")
        count = struct.unpack("<I", raw)[0]
        for _ in range(count):
            record = stream.read(50)
            if len(record) != 50:
                raise ValueError("Truncated binary STL facet data.")
            values = struct.unpack("<12fH", record)
            base = len(vertices)
            vertices.extend([values[3:6], values[6:9], values[9:12]])
            faces.append([base, base + 1, base + 2])
    if not faces:
        raise ValueError("No facets found in STL file.")
    return _deduplicate_stl_vertices(np.asarray(vertices, dtype=np.float64), np.asarray(faces, dtype=np.int64))


def _deduplicate_stl_vertices(vertices, faces, tolerance=None):
    """Scale-aware transitive vertex welding using union-find."""
    from scipy.spatial import cKDTree
    vertices = np.asarray(vertices, dtype=np.float64)
    faces = np.asarray(faces, dtype=np.int64)
    if not len(vertices):
        raise ValueError("STL contains no vertices.")
    extent = float(np.linalg.norm(np.ptp(vertices, axis=0)))
    tol = float(tolerance) if tolerance is not None else max(extent * 1e-7, np.finfo(float).eps * 32)
    parent = np.arange(len(vertices), dtype=np.int64)

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b in cKDTree(vertices).query_pairs(tol):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra
    roots = np.array([find(i) for i in range(len(vertices))])
    _, mapping = np.unique(roots, return_inverse=True)
    unique_vertices = np.zeros((mapping.max() + 1, 3), dtype=np.float64)
    counts = np.bincount(mapping)
    np.add.at(unique_vertices, mapping, vertices)
    unique_vertices /= counts[:, None]
    welded_faces = mapping[faces]
    nondegenerate = (
        (welded_faces[:, 0] != welded_faces[:, 1]) &
        (welded_faces[:, 1] != welded_faces[:, 2]) &
        (welded_faces[:, 0] != welded_faces[:, 2])
    )
    welded_faces = welded_faces[nondegenerate]
    if not len(welded_faces):
        raise ValueError("STL contains no non-degenerate triangles after vertex welding.")
    return _validate_mesh(unique_vertices, welded_faces)


def _save_stl_binary(path: Path, vertices, faces):
    with path.open("wb") as stream:
        stream.write(b"Forensic 3D Watermarking Suite".ljust(80, b"\0"))
        stream.write(struct.pack("<I", len(faces)))
        for face in faces:
            v0, v1, v2 = vertices[face]
            normal = np.cross(v1 - v0, v2 - v0)
            length = np.linalg.norm(normal)
            if length > 1e-15:
                normal = normal / length
            else:
                normal = np.zeros(3)
            stream.write(struct.pack("<3f", *normal))
            stream.write(struct.pack("<3f", *v0))
            stream.write(struct.pack("<3f", *v1))
            stream.write(struct.pack("<3f", *v2))
            stream.write(struct.pack("<H", 0))
