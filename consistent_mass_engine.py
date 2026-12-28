"""Optimized consistent-mass FEM spectral basis for mesh watermarking."""
from __future__ import annotations

import numpy as np
from scipy import sparse
from scipy.linalg import eigh
from scipy.sparse.csgraph import connected_components
from scipy.sparse.linalg import eigsh, ArpackNoConvergence


def _validate(vertices, faces):
    v=np.asarray(vertices,dtype=np.float64)
    f=np.asarray(faces,dtype=np.int64)
    if v.ndim!=2 or v.shape[1]!=3 or len(v)<3:
        raise ValueError("A mesh must contain at least three 3D vertices.")
    if f.ndim!=2 or f.shape[1]!=3 or len(f)<1:
        raise ValueError("A mesh must contain triangular faces.")
    if not np.isfinite(v).all():
        raise ValueError("Mesh vertices contain non-finite values.")
    if f.min()<0 or f.max()>=len(v):
        raise ValueError("Face indices are outside the vertex array.")
    return v,f


def build_cotangent_stiffness(vertices, faces):
    """Vectorized positive-semidefinite cotangent stiffness assembly."""
    v,f=_validate(vertices,faces)
    tri=v[f]
    area2=np.linalg.norm(np.cross(tri[:,1]-tri[:,0],tri[:,2]-tri[:,0]),axis=1)
    extent=float(np.linalg.norm(np.ptp(v,axis=0)))
    area_tol=max(extent*extent*1e-14,np.finfo(float).tiny)
    if np.any(area2*0.5<=area_tol):
        raise ValueError("Mesh contains degenerate or near-zero-area triangles.")
    rows=[]; cols=[]; data=[]
    for i,j,o in ((0,1,2),(1,2,0),(2,0,1)):
        a=tri[:,i]-tri[:,o]; b=tri[:,j]-tri[:,o]
        cot=np.einsum("ij,ij->i",a,b)/np.maximum(
            np.linalg.norm(np.cross(a,b),axis=1),area_tol)
        w=0.5*cot; vi=f[:,i]; vj=f[:,j]
        rows.extend((vi,vj,vi,vj)); cols.extend((vj,vi,vi,vj))
        data.extend((-w,-w,w,w))
    K=sparse.coo_matrix(
        (np.concatenate(data),(np.concatenate(rows),np.concatenate(cols))),
        shape=(len(v),len(v))).tocsr()
    K.sum_duplicates()
    return K


def build_consistent_mass(vertices, faces):
    """Linear-triangle consistent FEM mass matrix."""
    v,f=_validate(vertices,faces)
    tri=v[f]
    areas=0.5*np.linalg.norm(np.cross(tri[:,1]-tri[:,0],tri[:,2]-tri[:,0]),axis=1)
    if np.any(areas<=np.finfo(float).tiny):
        raise ValueError("Mesh contains zero-area triangles.")
    local=np.array([[2.,1.,1.],[1.,2.,1.],[1.,1.,2.]])
    rows=np.repeat(f,3,axis=1).reshape(-1)
    cols=np.tile(f,(1,3)).reshape(-1)
    vals=(areas[:,None,None]*local[None,:,:]/12.).reshape(-1)
    M=sparse.coo_matrix((vals,(rows,cols)),shape=(len(v),len(v))).tocsr()
    M.sum_duplicates()
    return M


def _edge_length(vertices, faces):
    e=np.vstack((faces[:,[0,1]],faces[:,[1,2]],faces[:,[2,0]]))
    d=np.linalg.norm(vertices[e[:,0]]-vertices[e[:,1]],axis=1)
    if not len(d) or not np.isfinite(d).all() or np.max(d)<=0:
        raise ValueError("Component has no valid non-zero edges.")
    return float(np.mean(d))


def _positive(values, vectors, count):
    order=np.argsort(values)
    values=np.asarray(values)[order]; vectors=np.asarray(vectors)[:,order]
    scale=max(float(np.max(np.abs(values))),np.finfo(float).tiny)
    ids=np.flatnonzero(values>max(1e-10*scale,np.finfo(float).tiny))[:count]
    return values[ids],vectors[:,ids]


def _deterministic_start_vector(size):
    """Return a fixed, non-zero ARPACK start vector for reproducible solves."""
    rng = np.random.default_rng(0x5EED + int(size))
    vector = rng.standard_normal(int(size))
    return vector / np.linalg.norm(vector)


def _canonicalize_eigenspaces(vectors, eigenvalues, mass, relative_tolerance=1e-10):
    """Choose a deterministic M-orthonormal basis, including repeated modes.

    Repeated eigenvalues permit arbitrary rotations within their eigenspace.
    A pivoted Gram-Schmidt procedure on rows of M@U fixes that rotation using
    vertex order and an explicit tie rule, independent of the solver basis.
    """
    vectors = np.asarray(vectors, dtype=np.float64).copy()
    eigenvalues = np.asarray(eigenvalues, dtype=np.float64)
    projected = np.asarray(mass @ vectors)
    start = 0
    while start < vectors.shape[1]:
        stop = start + 1
        scale = max(abs(float(eigenvalues[start])), np.finfo(float).tiny)
        while stop < vectors.shape[1] and abs(float(eigenvalues[stop] - eigenvalues[start])) <= relative_tolerance * scale:
            stop += 1
        block = vectors[:, start:stop]
        width = stop - start
        if width == 1:
            column = block[:, 0]
            magnitude = float(np.max(np.abs(column)))
            significant = np.flatnonzero(np.abs(column) > magnitude * 1e-10)
            pivot = int(significant[0]) if len(significant) else int(np.argmax(np.abs(column)))
            if column[pivot] < 0.0:
                block[:, 0] *= -1.0
            vectors[:, start:stop] = block
            start = stop
            continue
        residual = projected[:, start:stop].copy()
        coefficient_basis = []
        for _ in range(width):
            norms = np.linalg.norm(residual, axis=1)
            maximum = float(np.max(norms))
            if maximum <= np.finfo(float).tiny:
                raise RuntimeError("Could not construct a deterministic basis for a repeated eigenspace.")
            candidates = np.flatnonzero(norms >= maximum * (1.0 - 1e-8))
            pivot_row = int(candidates[0])
            coefficient = residual[pivot_row] / norms[pivot_row]
            coefficient_basis.append(coefficient)
            residual -= np.outer(residual @ coefficient, coefficient)
        vectors[:, start:stop] = block @ np.column_stack(coefficient_basis)
        start = stop
    return vectors


def compute_consistent_spectral_basis(vertices, faces, k=10,
                                      dense_limit=96, tolerance=1e-8):
    """Return k low modes U and compact mass projection M@U.

    U is M-orthonormal. Returning M@U avoids storing the full sparse mass
    matrix in the authenticated keyfile while preserving exact extraction.
    """
    v,f=_validate(vertices,faces)
    if int(k)<1 or k>=len(v):
        raise ValueError("k must be positive and smaller than the vertex count.")
    K=build_cotangent_stiffness(v,f)
    M=build_consistent_mass(v,f)
    ncomp,labels=connected_components(K,directed=False,return_labels=True)

    def solve(A,B,n,local_faces,count):
        if n<=dense_limit:
            return eigh(A.toarray(),B.toarray(),
                        subset_by_index=[0,min(n-1,count)])
        edge=_edge_length(v,local_faces)
        sigma=-1e-9/max(edge*edge,np.finfo(float).tiny)
        return eigsh(A,k=min(n-1,count+1),M=B,sigma=sigma,
                     which="LM",tol=tolerance,maxiter=max(3000,n*8),
                     v0=_deterministic_start_vector(n))

    if ncomp==1:
        if len(v)<=dense_limit:
            values,vectors=eigh(K.toarray(),M.toarray(),
                                subset_by_index=[0,min(len(v)-1,k)])
        else:
            sigma=-1e-9/max(_edge_length(v,f)**2,np.finfo(float).tiny)
            try:
                values,vectors=eigsh(K,k=min(len(v)-1,k+1),M=M,sigma=sigma,
                                     which="LM",tol=tolerance,
                                     maxiter=max(5000,len(v)*8),
                                     v0=_deterministic_start_vector(len(v)))
            except ArpackNoConvergence as exc:
                if exc.eigenvalues is None or len(exc.eigenvalues)<k+1:
                    raise RuntimeError("Consistent-mass eigensolve did not converge.") from exc
                values,vectors=exc.eigenvalues,exc.eigenvectors
        values,vectors=_positive(values,vectors,k)
        if len(values)<k:
            raise RuntimeError(f"Only {len(values)} positive consistent-mass modes found.")
        for j in range(k):
            vectors[:,j]/=np.sqrt(float(vectors[:,j]@(M@vectors[:,j])))
        vectors=_canonicalize_eigenspaces(vectors,values,M)
        return values,vectors,np.asarray(M@vectors)

    # Group vertices and faces once rather than scanning/allocating the full
    # mesh once per component (important for hundreds of fragments).
    vo=np.argsort(labels,kind="stable")
    vc=np.bincount(labels,minlength=ncomp); vptr=np.r_[0,np.cumsum(vc)]
    fl=labels[f[:,0]]
    if not (np.array_equal(fl,labels[f[:,1]]) and np.array_equal(fl,labels[f[:,2]])):
        raise RuntimeError("A face unexpectedly spans connected components.")
    fo=np.argsort(fl,kind="stable")
    fc=np.bincount(fl,minlength=ncomp); fptr=np.r_[0,np.cumsum(fc)]

    records=[]
    for ci in range(ncomp):
        ids=vo[vptr[ci]:vptr[ci+1]]
        fids=fo[fptr[ci]:fptr[ci+1]]
        if len(ids)<3 or not len(fids):
            continue
        lf=f[fids]; A=K[ids][:,ids].tocsr(); B=M[ids][:,ids].tocsr()
        try:
            vals,vec=solve(A,B,len(ids),lf,1)
        except ArpackNoConvergence as exc:
            if exc.eigenvalues is None or len(exc.eigenvalues)<2:
                continue
            vals,vec=exc.eigenvalues,exc.eigenvectors
        vals,vec=_positive(vals,vec,1)
        if len(vals):
            records.append((float(vals[0]),ids,lf,A,B))
    records.sort(key=lambda x:x[0])
    if not records:
        raise RuntimeError("No positive consistent-mass component modes found.")

    candidates=[]
    # Seed with full spectra from the components with the lowest first modes.
    for first,ids,lf,A,B in records[:k]:
        vals,vec=solve(A,B,len(ids),lf,k)
        vals,vec=_positive(vals,vec,k)
        for value,phi in zip(vals,vec.T):
            norm=np.sqrt(float(phi@(B@phi)))
            if norm>np.finfo(float).tiny:
                candidates.append((float(value),ids,phi/norm))

    # A component whose first positive mode is already above the current kth
    # candidate cannot contribute a lower global mode; stop at that bound.
    for first,ids,lf,A,B in records[k:]:
        candidates.sort(key=lambda x:x[0])
        if len(candidates)>=k and first>=candidates[k-1][0]:
            break
        vals,vec=solve(A,B,len(ids),lf,k)
        vals,vec=_positive(vals,vec,k)
        for value,phi in zip(vals,vec.T):
            norm=np.sqrt(float(phi@(B@phi)))
            if norm>np.finfo(float).tiny:
                candidates.append((float(value),ids,phi/norm))

    candidates.sort(key=lambda x:x[0])
    if len(candidates)<k:
        raise RuntimeError(f"Only {len(candidates)} consistent-mass modes assembled.")
    eigenvalues=np.asarray([x[0] for x in candidates[:k]],dtype=np.float64)
    eigenvectors=np.zeros((len(v),k),dtype=np.float64)
    for j,(_,ids,phi) in enumerate(candidates[:k]):
        eigenvectors[ids,j]=phi
    eigenvectors=_canonicalize_eigenspaces(eigenvectors,eigenvalues,M)
    return eigenvalues,eigenvectors,np.asarray(M@eigenvectors)
