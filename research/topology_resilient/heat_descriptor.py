"""Continuous-surface descriptor experiments for Candidate D0.

The anchor uses six area-weighted PCA-extremal regions; the distance field
itself is computed intrinsically with the heat method. PCA is extrinsic and
requires a non-ambiguous principal frame, so this is not fully intrinsic.
"""
from __future__ import annotations
import numpy as np
import trimesh
from surface_correspondence import TriangleSurfaceIndex
from research.topology_resilient.heat_method import compute_heat_distance

def _surface_mass_and_centroid(vertices, faces):
    V=np.asarray(vertices,dtype=np.float64); F=np.asarray(faces,dtype=np.int64)
    tri=V[F]
    cross=np.cross(tri[:,1]-tri[:,0],tri[:,2]-tri[:,0])
    area=0.5*np.linalg.norm(cross,axis=1)
    if np.any(~np.isfinite(area)) or np.any(area<=np.finfo(float).eps):
        raise ValueError("mesh contains degenerate or zero-area triangles.")
    mass=np.zeros(len(V),dtype=np.float64)
    np.add.at(mass,F.reshape(-1),np.repeat(area/3.0,3))
    centroid=np.sum(np.mean(tri,axis=1)*area[:,None],axis=0)/area.sum()
    return mass,centroid,float(area.sum())

def pca_extremal_source_weights(vertices, faces, *, bandwidth_fraction=0.04,
                                support_fraction=0.08, eigen_gap_tolerance=0.02):
    """Build six area-weighted PCA-extremal source patches.

    Opposite extrema are included together, so PCA axis sign choices do not
    affect the source set. Near-degenerate PCA spectra are rejected instead of
    silently choosing unstable axes. This is an extrinsic anchor baseline;
    heat distances from the resulting regions are intrinsic.
    """
    if not np.isfinite(bandwidth_fraction) or bandwidth_fraction<=0:
        raise ValueError("bandwidth_fraction must be finite and positive.")
    if not np.isfinite(support_fraction) or support_fraction<=0:
        raise ValueError("support_fraction must be finite and positive.")
    V=np.asarray(vertices,dtype=np.float64)
    mass,centroid,total_area=_surface_mass_and_centroid(V,faces)
    centered=V-centroid
    F=np.asarray(faces,dtype=np.int64)
    tri=V[F]
    tri_sum=np.sum(tri,axis=1)
    sum_outer=np.einsum("fki,fkj->fij",tri,tri)
    centroid_outer=np.einsum("fi,fj->fij",tri_sum,tri_sum)
    face_area=0.5*np.linalg.norm(
        np.cross(tri[:,1]-tri[:,0],tri[:,2]-tri[:,0]),axis=1
    )
    # Exact second moment integral for a linearly parameterized triangle.
    face_moment=(sum_outer+centroid_outer)/12.0
    covariance=np.einsum("f,fij->ij",face_area,face_moment)/total_area
    covariance-=np.outer(centroid,centroid)
    eigenvalues,eigenvectors=np.linalg.eigh(covariance)
    order=np.argsort(eigenvalues)[::-1]
    eigenvalues=eigenvalues[order]; axes=eigenvectors[:,order]
    scale=max(float(eigenvalues[0]),np.finfo(float).tiny)
    gaps=(eigenvalues[:-1]-eigenvalues[1:])/scale
    if np.any(gaps<eigen_gap_tolerance):
        raise ValueError("PCA anchor frame is ambiguous: principal eigenvalues are too close.")
    weights=np.zeros(len(V),dtype=np.float64)
    for axis_index in range(3):
        projection=centered@axes[:,axis_index]
        lo=float(np.min(projection)); hi=float(np.max(projection))
        extent=hi-lo
        if extent<=np.finfo(float).eps:
            raise ValueError("PCA anchor axis has negligible extent.")
        bandwidth=bandwidth_fraction*extent
        support=support_fraction*extent
        for extreme in (lo,hi):
            gap=np.abs(projection-extreme)
            selected=gap<=support
            density=np.exp(-0.5*(gap[selected]/bandwidth)**2)
            weights[selected]+=mass[selected]*density
    if weights.sum()<=np.finfo(float).tiny:
        raise ValueError("PCA extremal source regions contain no supported vertices.")
    return weights/weights.sum()

def compute_heat_descriptor(vertices, faces, *, bandwidth_fraction=0.04, time_scale=1.0):
    """Compute an area-normalized heat distance field from PCA-extremal regions."""
    V=np.asarray(vertices,dtype=np.float64); F=np.asarray(faces,dtype=np.int64)
    weights=pca_extremal_source_weights(V,F,bandwidth_fraction=bandwidth_fraction)
    distance=compute_heat_distance(V,F,source_weights=weights,time_scale=time_scale)
    mass,_,area=_surface_mass_and_centroid(V,F)
    field=distance/np.sqrt(area)
    mean=float(np.sum(mass*field)/mass.sum())
    centered=field-mean
    rms=float(np.sqrt(np.sum(mass*centered**2)/mass.sum()))
    if rms<=np.finfo(float).eps:
        raise RuntimeError("heat descriptor has negligible variance.")
    return centered/rms

def _interp(values, faces, face_ids, barycentric):
    return np.einsum("ij,ij->i",values[np.asarray(faces)[face_ids]],barycentric)

def _corr(a,b):
    a=np.asarray(a,dtype=float); b=np.asarray(b,dtype=float)
    if len(a)<3 or np.std(a)<=1e-12 or np.std(b)<=1e-12:
        return None
    return float(np.corrcoef(a,b)[0,1])

def compare_heat_descriptors(reference_vertices, reference_faces, reference_field,
                             candidate_vertices, candidate_faces, candidate_field,
                             *, sample_count=3000, seed=20261229,
                             max_projection_distance_over_mean_edge=0.10):
    """Compare fields via bidirectional area-weighted surface projection.

    Returns separate directional coverage/correlation. The conservative score
    is the minimum directional correlation, and is omitted when coverage is
    insufficient. No rigid registration is attempted here.
    """
    RV=np.asarray(reference_vertices,dtype=float); RF=np.asarray(reference_faces,dtype=np.int64)
    CV=np.asarray(candidate_vertices,dtype=float); CF=np.asarray(candidate_faces,dtype=np.int64)
    rmesh=trimesh.Trimesh(vertices=RV,faces=RF,process=False)
    cmesh=trimesh.Trimesh(vertices=CV,faces=CF,process=False)
    rmean=float(np.mean(rmesh.edges_unique_length))
    if rmean<=0 or not np.isfinite(rmean):
        raise ValueError("reference mesh has no usable mean edge length.")
    limit=float(max_projection_distance_over_mean_edge)*rmean
    rpoints,rface=trimesh.sample.sample_surface(rmesh,int(sample_count),seed=int(seed))
    cpoints,cface=trimesh.sample.sample_surface(cmesh,int(sample_count),seed=int(seed)+1)
    ridx=TriangleSurfaceIndex(RV,RF); cidx=TriangleSurfaceIndex(CV,CF)
    _,dr,fc,bc=cidx.query(rpoints)
    _,dc,fr,br=ridx.query(cpoints)
    r_valid=dr<=limit; c_valid=dc<=limit
    r_to_c_corr=_corr(
        _interp(reference_field,RF,rface[r_valid],
                trimesh.triangles.points_to_barycentric(
                    rmesh.triangles[rface[r_valid]],rpoints[r_valid])),
        _interp(candidate_field,CF,fc[r_valid],bc[r_valid]))
    c_to_r_corr=_corr(
        _interp(candidate_field,CF,cface[c_valid],
                trimesh.triangles.points_to_barycentric(
                    cmesh.triangles[cface[c_valid]],cpoints[c_valid])),
        _interp(reference_field,RF,fr[c_valid],br[c_valid]))
    coverage_rc=float(np.mean(r_valid)); coverage_cr=float(np.mean(c_valid))
    correlations=[x for x in (r_to_c_corr,c_to_r_corr) if x is not None]
    sufficient=(coverage_rc>=0.80 and coverage_cr>=0.80 and len(correlations)==2)
    return {
        "reference_to_candidate_coverage":coverage_rc,
        "candidate_to_reference_coverage":coverage_cr,
        "reference_to_candidate_descriptor_correlation":r_to_c_corr,
        "candidate_to_reference_descriptor_correlation":c_to_r_corr,
        "conservative_descriptor_correlation":min(correlations) if sufficient else None,
        "reference_to_candidate_projection_p95_over_mean_edge":float(np.percentile(dr,95)/rmean),
        "candidate_to_reference_projection_p95_over_mean_edge":float(np.percentile(dc,95)/rmean),
        "max_projection_distance_over_mean_edge":float(max_projection_distance_over_mean_edge),
        "sample_count":int(sample_count),
        "sufficient_bidirectional_coverage":bool(sufficient),
    }
