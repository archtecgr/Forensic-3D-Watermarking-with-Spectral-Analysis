"""Research-only intrinsic-Delaunay heat-method distance solver.

Non-Delaunay interior edges are flipped using intrinsic lengths obtained by
unfolding adjacent triangles. Embedded 3-D vertex positions are not modified.
"""
from __future__ import annotations

from collections import defaultdict
import warnings
import numpy as np
from scipy import sparse
from scipy.sparse.linalg import MatrixRankWarning, spsolve


def _edge(a, b):
    return (a, b) if a < b else (b, a)


def _angle(a, b, opposite):
    return float(np.arccos(np.clip(
        (a*a + b*b - opposite*opposite) / (2.0*a*b), -1.0, 1.0
    )))


def intrinsic_delaunay_triangulation(vertices, faces, *, tolerance=1e-10,
                                     max_flips=None):
    """Return intrinsic-Delaunay faces, edge lengths, and number of flips."""
    V = np.asarray(vertices, dtype=float)
    F = np.asarray(faces, dtype=np.int64).copy()
    if V.ndim != 2 or V.shape[1] != 3 or len(V) < 3 or not np.isfinite(V).all():
        raise ValueError("vertices must be a finite (n, 3) array.")
    if F.ndim != 2 or F.shape[1] != 3 or not len(F):
        raise ValueError("faces must be a non-empty (m, 3) triangle array.")
    if F.min() < 0 or F.max() >= len(V):
        raise ValueError("faces contain an out-of-range vertex index.")
    if np.any((F[:,0] == F[:,1]) | (F[:,1] == F[:,2]) | (F[:,0] == F[:,2])):
        raise ValueError("faces must not contain repeated vertex indices.")
    lengths = {}
    for tri in F:
        for a, b in ((tri[0],tri[1]),(tri[1],tri[2]),(tri[2],tri[0])):
            key = _edge(int(a), int(b))
            lengths[key] = float(np.linalg.norm(V[key[0]]-V[key[1]]))
            if not np.isfinite(lengths[key]) or lengths[key] <= np.finfo(float).eps:
                raise ValueError("mesh contains a zero-length or invalid edge.")
    max_flips = max_flips if max_flips is not None else max(100,20*len(lengths))
    flips = 0
    while flips < max_flips:
        incidence = defaultdict(list)
        for fi, tri in enumerate(F):
            for a,b,c in ((tri[0],tri[1],tri[2]),(tri[1],tri[2],tri[0]),(tri[2],tri[0],tri[1])):
                incidence[_edge(int(a),int(b))].append((fi,int(c)))
        if any(len(x)>2 for x in incidence.values()):
            raise ValueError("intrinsic Delaunay solver requires a manifold mesh.")
        used, new_edges, batch = set(), set(), []
        for edge, adjacent in incidence.items():
            if len(adjacent)!=2: continue
            (f0,c),(f1,d)=adjacent
            a,b=edge; new_edge=_edge(c,d)
            if c==d or new_edge in incidence or new_edge in new_edges or f0 in used or f1 in used:
                continue
            ab=lengths[edge]
            ac,bc=lengths[_edge(a,c)],lengths[_edge(b,c)]
            ad,bd=lengths[_edge(a,d)],lengths[_edge(b,d)]
            if _angle(ac,bc,ab)+_angle(ad,bd,ab)<=np.pi+tolerance: continue
            xc=(ac*ac+ab*ab-bc*bc)/(2*ab)
            xd=(ad*ad+ab*ab-bd*bd)/(2*ab)
            yc2,yd2=ac*ac-xc*xc,ad*ad-xd*xd
            if yc2<=0 or yd2<=0: continue
            new_length=float(np.hypot(xc-xd,np.sqrt(yc2)+np.sqrt(yd2)))
            if not np.isfinite(new_length) or new_length<=np.finfo(float).eps: continue
            batch.append((edge,new_edge,f0,f1,c,d,b,a,new_length))
            used.update((f0,f1)); new_edges.add(new_edge)
        if not batch: break
        for edge,new_edge,f0,f1,c,d,b,a,new_length in batch:
            F[f0]=(c,d,b); F[f1]=(d,c,a)
            del lengths[edge]; lengths[new_edge]=new_length
        flips += len(batch)
    if flips>=max_flips:
        raise RuntimeError("intrinsic Delaunay edge-flip limit reached before convergence.")
    incidence=defaultdict(list)
    for tri in F:
        for a,b,c in ((tri[0],tri[1],tri[2]),(tri[1],tri[2],tri[0]),(tri[2],tri[0],tri[1])):
            incidence[_edge(int(a),int(b))].append(int(c))
    for edge,opp in incidence.items():
        if len(opp)==2:
            a,b=edge; c,d=opp; ab=lengths[edge]
            if _angle(lengths[_edge(a,c)],lengths[_edge(b,c)],ab)+_angle(lengths[_edge(a,d)],lengths[_edge(b,d)],ab)>np.pi+1e-7:
                raise RuntimeError("intrinsic Delaunay verification failed.")
    return F,lengths,flips


def _face_geometry(faces, lengths):
    F=np.asarray(faces,dtype=np.int64)
    areas=np.empty(len(F)); grads=np.empty((len(F),3,2))
    for i,(a,b,c) in enumerate(F):
        ab,ac,bc=lengths[_edge(int(a),int(b))],lengths[_edge(int(a),int(c))],lengths[_edge(int(b),int(c))]
        x=(ac*ac+ab*ab-bc*bc)/(2*ab); y2=ac*ac-x*x
        if min(ab,ac,bc)<=0 or y2<=np.finfo(float).eps:
            raise ValueError("intrinsic triangulation contains a degenerate triangle.")
        y=np.sqrt(y2); p=np.array([[0.,0.],[ab,0.],[x,y]])
        twice=ab*y; areas[i]=0.5*twice
        grads[i,0]=[p[1,1]-p[2,1],p[2,0]-p[1,0]]/twice
        grads[i,1]=[p[2,1]-p[0,1],p[0,0]-p[2,0]]/twice
        grads[i,2]=[p[0,1]-p[1,1],p[1,0]-p[0,0]]/twice
    return areas,grads


def compute_heat_distance_intrinsic_delaunay(vertices, faces, source_vertices=None,
                                               *, source_weights=None, time_scale=1.0,
                                               delaunay_tolerance=1e-10):
    """Compute heat-method distances using an intrinsic-Delaunay cotan FEM operator."""
    V=np.asarray(vertices,dtype=float); F=np.asarray(faces,dtype=np.int64)
    if V.ndim!=2 or V.shape[1]!=3 or len(V)<3 or not np.isfinite(V).all():
        raise ValueError("vertices must be a finite (n, 3) array.")
    if F.ndim!=2 or F.shape[1]!=3 or not len(F):
        raise ValueError("faces must be a non-empty (m, 3) triangle array.")
    if (source_vertices is None)==(source_weights is None):
        raise ValueError("provide exactly one of source_vertices or source_weights.")
    if source_vertices is not None:
        sources=np.unique(np.asarray(source_vertices,dtype=np.int64).reshape(-1))
        if not len(sources) or np.any(sources<0) or np.any(sources>=len(V)):
            raise ValueError("source_vertices must contain valid vertex indices.")
        weights=None
    else:
        weights=np.asarray(source_weights,dtype=float).reshape(-1)
        if weights.shape!=(len(V),) or not np.isfinite(weights).all() or np.any(weights<0) or weights.sum()<=0:
            raise ValueError("source_weights must be finite, non-negative and have positive total.")
        sources=np.flatnonzero(weights>0)
    if not np.isfinite(time_scale) or time_scale<=0:
        raise ValueError("time_scale must be finite and positive.")
    edges=np.vstack((F[:,[0,1]],F[:,[1,2]],F[:,[2,0]]))
    adjacency=sparse.coo_matrix((np.ones(2*len(edges)),
        (np.r_[edges[:,0],edges[:,1]],np.r_[edges[:,1],edges[:,0]])),shape=(len(V),len(V))).tocsr()
    if sparse.csgraph.connected_components(adjacency,directed=False,return_labels=False)!=1:
        raise ValueError("intrinsic Delaunay heat distance requires one connected component.")
    Fd,lengths,_=intrinsic_delaunay_triangulation(V,F,tolerance=delaunay_tolerance)
    areas,grads=_face_geometry(Fd,lengths)
    mass=np.zeros(len(V)); np.add.at(mass,Fd.reshape(-1),np.repeat(areas/3,3))
    if np.any(mass<=0) or not np.isfinite(mass).all():
        raise ValueError("every vertex must have finite positive incident intrinsic area.")
    rows=[]; cols=[]; vals=[]
    for tri,area,grad in zip(Fd,areas,grads):
        local=area*(grad@grad.T)
        for i in range(3):
            for j in range(3):
                rows.append(int(tri[i])); cols.append(int(tri[j])); vals.append(float(local[i,j]))
    L=sparse.coo_matrix((vals,(rows,cols)),shape=(len(V),len(V))).tocsr(); L.sum_duplicates()
    rhs=np.zeros(len(V))
    if weights is None: rhs[sources]=mass[sources]
    else: rhs=weights.copy()
    rhs/=rhs.sum()
    t=float(time_scale)*float(np.mean(list(lengths.values())))**2
    with warnings.catch_warnings():
        warnings.simplefilter("error",MatrixRankWarning)
        heat=spsolve((sparse.diags(mass)+t*L).tocsc(),rhs)
    if not np.isfinite(heat).all(): raise RuntimeError("intrinsic heat diffusion solve returned non-finite values.")
    grad_u=np.einsum("fi,fij->fj",heat[Fd],grads)
    norms=np.linalg.norm(grad_u,axis=1); X=np.zeros_like(grad_u)
    valid=norms>np.finfo(float).eps; X[valid]=-grad_u[valid]/norms[valid,None]
    div=np.zeros(len(V))
    for k in range(3):
        np.add.at(div,Fd[:,k],areas*np.einsum("fi,fi->f",grads[:,k,:],X))
    gauge=int(sources[0]); free=np.ones(len(V)); free[gauge]=0
    P=sparse.diags(free); A=P@L@P+sparse.diags(1-free); div*=free
    with warnings.catch_warnings():
        warnings.simplefilter("error",MatrixRankWarning)
        distance=spsolve(A.tocsc(),div)
    if not np.isfinite(distance).all(): raise RuntimeError("intrinsic Poisson solve returned non-finite values.")
    distance-=float(np.min(distance))
    return np.maximum(distance,0.0)
