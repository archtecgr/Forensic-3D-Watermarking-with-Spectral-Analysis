"""Reproducible real-mesh D0 descriptor-transfer benchmark.

This is a representation-feasibility experiment only. It does not embed or
detect a watermark. The candidate and reference meshes are assumed aligned.
"""
from __future__ import annotations
import argparse, csv, json, sys, time
from pathlib import Path
import numpy as np
import trimesh

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from mesh_io import load_mesh
from research.topology_resilient.heat_descriptor import (
    compute_heat_descriptor, compare_heat_descriptors
)

def _compact(vertices,faces):
    used,inverse=np.unique(np.asarray(faces).reshape(-1),return_inverse=True)
    return np.asarray(vertices)[used],inverse.reshape(-1,3)

def _cluster_decimate(vertices,faces,reduction):
    target=max(4,int(len(vertices)*(1.0-reduction)))
    lower=vertices.min(axis=0)
    extent=max(float(np.ptp(vertices,axis=0).max()),1e-12)
    bins=max(2,round(target**(1.0/3.0)))
    best=None
    for _ in range(32):
        _,inverse=np.unique(
            np.floor((vertices-lower)/(extent/bins)).astype(np.int64),
            axis=0,return_inverse=True
        )
        counts=np.bincount(inverse)
        new_vertices=np.zeros((len(counts),3),dtype=np.float64)
        np.add.at(new_vertices,inverse,vertices)
        new_vertices/=counts[:,None]
        new_faces=inverse[faces]
        valid=((new_faces[:,0]!=new_faces[:,1])&
               (new_faces[:,1]!=new_faces[:,2])&
               (new_faces[:,0]!=new_faces[:,2]))
        new_faces=new_faces[valid]
        if not len(new_faces):
            bins=max(2,bins+1); continue
        _,keep=np.unique(np.sort(new_faces,axis=1),axis=0,return_index=True)
        new_faces=new_faces[np.sort(keep)]
        new_vertices,new_faces=_compact(new_vertices,new_faces)
        best=(new_vertices,new_faces)
        if abs(len(new_vertices)-target)/target<0.12:
            break
        bins=max(2,int(bins*(0.88 if len(new_vertices)>target else 1.08)))
    if best is None:
        raise ValueError("vertex clustering removed all faces")
    return best

def _cases(vertices,faces,seed):
    mesh=trimesh.Trimesh(vertices=vertices,faces=faces,process=False)
    permutation=np.random.default_rng(seed).permutation(len(vertices))
    inverse=np.empty_like(permutation); inverse[permutation]=np.arange(len(permutation))
    yield "vertex_permutation",vertices[permutation],inverse[faces]
    sv,sf=trimesh.remesh.subdivide(vertices,faces)
    yield "linear_subdivision",sv,sf
    mean_edge=float(np.mean(mesh.edges_unique_length))
    for sigma in (0.001,0.002,0.005):
        noise=np.random.default_rng(seed+int(sigma*1e6)).normal(size=vertices.shape)
        yield f"gaussian_noise_{sigma:g}_edge",vertices+noise*sigma*mean_edge,faces
    for iterations in (5,20):
        sm=trimesh.Trimesh(vertices=vertices.copy(),faces=faces.copy(),process=False)
        trimesh.smoothing.filter_taubin(sm,lamb=0.5,nu=0.53,iterations=iterations)
        yield f"taubin_smoothing_{iterations}",sm.vertices,sm.faces
    for reduction in (0.25,0.50,0.70):
        vv,ff=_cluster_decimate(vertices,faces,reduction)
        yield f"vertex_cluster_decimation_{int(reduction*100)}pct",vv,ff
    # Retain the half-space with lower x-centroid values. Disconnected crops
    # are recorded as errors rather than silently repaired.
    face_x=mesh.triangles_center[:,0]
    keep=np.flatnonzero(face_x<=float(np.quantile(face_x,0.5)))
    cropped=mesh.submesh([keep],append=True,repair=False)
    yield "half_surface_crop",np.asarray(cropped.vertices),np.asarray(cropped.faces)

def run(args):
    out=Path(args.out); out.mkdir(parents=True,exist_ok=True)
    rows=[]
    summary={"protocol":"Candidate D0 descriptor transfer; no watermark embedding/detection",
             "seed":args.seed,"sample_count":args.samples,
             "max_projection_distance_over_mean_edge":args.max_projection_distance,
             "objects":[]}
    for oid in args.objects:
        path=Path(args.input_dir)/f"object_{oid:02d}.obj"
        if not path.exists(): raise FileNotFoundError(path)
        vertices,faces=load_mesh(str(path))
        vertices=np.asarray(vertices,dtype=np.float64)
        faces=np.asarray(faces,dtype=np.int64)
        start=time.time(); reference_field=compute_heat_descriptor(vertices,faces)
        exact={"object_id":oid,"case":"exact_reference","vertices":len(vertices),
               "faces":len(faces),"elapsed_seconds":round(time.time()-start,4),
               "conservative_descriptor_correlation":1.0,
               "reference_to_candidate_coverage":1.0,
               "candidate_to_reference_coverage":1.0,
               "sufficient_bidirectional_coverage":True,"status":"ok"}
        rows.append(exact)
        object_row={"object_id":oid,"source_vertices":len(vertices),
                    "source_faces":len(faces),"cases":[exact]}
        for case_index,(name,candidate_v,candidate_f) in enumerate(
            _cases(vertices,faces,args.seed+oid)
        ):
            t0=time.time()
            row={"object_id":oid,"case":name,"vertices":len(candidate_v),
                 "faces":len(candidate_f)}
            try:
                candidate_field=compute_heat_descriptor(candidate_v,candidate_f)
                metrics=compare_heat_descriptors(
                    vertices,faces,reference_field,candidate_v,candidate_f,
                    candidate_field,sample_count=args.samples,
                    seed=args.seed+oid*100+case_index,
                    max_projection_distance_over_mean_edge=args.max_projection_distance,
                )
                row.update(metrics); row["status"]="ok"
            except Exception as exc:
                row.update({"status":"error","error":f"{type(exc).__name__}: {exc}"})
            row["elapsed_seconds"]=round(time.time()-t0,4)
            rows.append(row); object_row["cases"].append(row)
        summary["objects"].append(object_row)
    json_path=out/"candidate-d0-descriptor-results.json"
    csv_path=out/"candidate-d0-descriptor-results.csv"
    json_path.write_text(json.dumps(summary,indent=2,sort_keys=True),encoding="utf-8")
    fields=sorted({key for row in rows for key in row})
    with csv_path.open("w",newline="",encoding="utf-8") as stream:
        writer=csv.DictWriter(stream,fieldnames=fields)
        writer.writeheader(); writer.writerows(rows)
    print(json.dumps({"json":str(json_path),"csv":str(csv_path),
                      "objects":len(summary["objects"]),"rows":len(rows),
                      "errors":sum(r.get("status")=="error" for r in rows)},indent=2))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir",required=True)
    parser.add_argument("--out",default="candidate-d0-results")
    parser.add_argument("--objects",nargs="+",type=int,default=[3,5,10])
    parser.add_argument("--samples",type=int,default=3000)
    parser.add_argument("--seed",type=int,default=20261229)
    parser.add_argument("--max-projection-distance",type=float,default=0.15)
    run(parser.parse_args())

if __name__=="__main__":
    main()
