"""Research-only heat-method geodesic distance primitives for Candidate D."""
from __future__ import annotations
import warnings
import numpy as np
from scipy import sparse
from scipy.sparse.linalg import MatrixRankWarning, spsolve

def _validate_inputs(vertices, faces, source_vertices=None, source_weights=None):
    vertices = np.asarray(vertices, dtype=np.float64)
    faces = np.asarray(faces, dtype=np.int64)
    if vertices.ndim != 2 or vertices.shape[1] != 3 or len(vertices) < 3:
        raise ValueError("vertices must have shape (n, 3) with at least three rows.")
    if faces.ndim != 2 or faces.shape[1] != 3 or len(faces) < 1:
        raise ValueError("faces must have shape (m, 3) with at least one triangle.")
    if not np.isfinite(vertices).all():
        raise ValueError("vertices must contain only finite coordinates.")
    if np.any(faces < 0) or np.any(faces >= len(vertices)):
        raise ValueError("faces contain an out-of-range vertex index.")
    if np.any((faces[:,0] == faces[:,1]) | (faces[:,1] == faces[:,2]) | (faces[:,0] == faces[:,2])):
        raise ValueError("faces must not contain repeated vertex indices.")
    if (source_vertices is None) == (source_weights is None):
        raise ValueError("provide exactly one of source_vertices or source_weights.")
    if source_vertices is not None:
        sources = np.unique(np.asarray(source_vertices, dtype=np.int64).reshape(-1))
        if len(sources) == 0 or np.any(sources < 0) or np.any(sources >= len(vertices)):
            raise ValueError("source_vertices must contain valid vertex indices.")
        weights = None
    else:
        weights = np.asarray(source_weights, dtype=np.float64).reshape(-1)
        if weights.shape != (len(vertices),) or not np.isfinite(weights).all():
            raise ValueError("source_weights must be a finite vector with one value per vertex.")
        if np.any(weights < 0.0) or float(weights.sum()) <= 0.0:
            raise ValueError("source_weights must be non-negative with positive total.")
        sources = np.flatnonzero(weights > 0.0)
    return vertices, faces, sources, weights

def _cotangent_operators(vertices, faces):
    tri = vertices[faces]
    cross = np.cross(tri[:,1]-tri[:,0], tri[:,2]-tri[:,0])
    twice_area = np.linalg.norm(cross, axis=1)
    if np.any(twice_area <= np.finfo(float).eps):
        raise ValueError("mesh contains degenerate or zero-area triangles.")
    areas = 0.5 * twice_area
    cots = (
        np.einsum("ij,ij->i", tri[:,1]-tri[:,0], tri[:,2]-tri[:,0])/twice_area,
        np.einsum("ij,ij->i", tri[:,0]-tri[:,1], tri[:,2]-tri[:,1])/twice_area,
        np.einsum("ij,ij->i", tri[:,0]-tri[:,2], tri[:,1]-tri[:,2])/twice_area,
    )
    rows, cols, vals = [], [], []
    for (i,j), cot in zip(((1,2),(0,2),(0,1)), cots):
        a,b = faces[:,i], faces[:,j]
        w = 0.5*cot
        rows.extend((a,b,a,b)); cols.extend((a,b,b,a))
        vals.extend((w,w,-w,-w))
    L = sparse.coo_matrix((np.concatenate(vals),
        (np.concatenate(rows),np.concatenate(cols))),
        shape=(len(vertices),len(vertices))).tocsr()
    L.sum_duplicates()
    mass = np.zeros(len(vertices))
    np.add.at(mass, faces.reshape(-1), np.repeat(areas/3.0,3))
    if np.any(mass <= 0) or not np.isfinite(mass).all():
        raise ValueError("every vertex must have finite positive incident area.")
    # Face-edge mean avoids an expensive global unique/sort pass. Shared
    # interior edges are counted twice; this is a stable scale estimate.
    edges = np.vstack((faces[:,[0,1]],faces[:,[1,2]],faces[:,[2,0]]))
    mean_edge = float(np.mean(np.linalg.norm(vertices[edges[:,0]]-vertices[edges[:,1]],axis=1)))
    return L,mass,areas,cross,twice_area,mean_edge

def compute_heat_distance(vertices, faces, source_vertices=None, *, source_weights=None, time_scale=1.0):
    """Approximate geodesic distance from a point/set or nonnegative source density."""
    V,F,sources,weights = _validate_inputs(vertices,faces,source_vertices,source_weights)
    if not np.isfinite(time_scale) or time_scale <= 0:
        raise ValueError("time_scale must be finite and positive.")
    L,mass,areas,cross,twice_area,mean_edge = _cotangent_operators(V,F)
    edges = np.vstack((F[:,[0,1]],F[:,[1,2]],F[:,[2,0]]))
    adjacency = sparse.coo_matrix((np.ones(2*len(edges)),
        (np.r_[edges[:,0],edges[:,1]],np.r_[edges[:,1],edges[:,0]])),
        shape=(len(V),len(V))).tocsr()
    if sparse.csgraph.connected_components(adjacency,directed=False,return_labels=False) != 1:
        raise ValueError("Candidate D heat distance currently requires one connected component.")
    if weights is None:
        rhs = np.zeros(len(V)); rhs[sources] = mass[sources]
    else:
        rhs = weights.copy()
    rhs /= rhs.sum()
    t = float(time_scale)*mean_edge**2
    with warnings.catch_warnings():
        warnings.simplefilter("error",MatrixRankWarning)
        heat = spsolve((sparse.diags(mass)+t*L).tocsc(),rhs)
    if not np.isfinite(heat).all():
        raise RuntimeError("heat diffusion solve returned non-finite values.")
    tri = V[F]; normals = cross/twice_area[:,None]
    g0 = np.cross(normals,tri[:,2]-tri[:,1])/twice_area[:,None]
    g1 = np.cross(normals,tri[:,0]-tri[:,2])/twice_area[:,None]
    g2 = np.cross(normals,tri[:,1]-tri[:,0])/twice_area[:,None]
    grad = heat[F[:,0],None]*g0 + heat[F[:,1],None]*g1 + heat[F[:,2],None]*g2
    norm = np.linalg.norm(grad,axis=1)
    X = np.zeros_like(grad); ok = norm > np.finfo(float).eps
    X[ok] = -grad[ok]/norm[ok,None]
    div = np.zeros(len(V))
    for k,g in enumerate((g0,g1,g2)):
        np.add.at(div,F[:,k],areas*np.einsum("ij,ij->i",g,X))
    # Fix only the Poisson gauge with one vertex. The source density itself
    # determines the distance basin; pinning every support vertex would impose
    # an artificial flat zero plateau whose boundary changes with tessellation.
    gauge = int(sources[0])
    free = np.ones(len(V)); free[gauge] = 0.0
    P = sparse.diags(free)
    A = P@L@P + sparse.diags(1.0-free)
    div *= free
    with warnings.catch_warnings():
        warnings.simplefilter("error",MatrixRankWarning)
        d = spsolve(A.tocsc(),div)
    if not np.isfinite(d).all():
        raise RuntimeError("Poisson distance solve returned non-finite values.")
    d -= float(np.min(d))
    return np.maximum(d,0.0)
