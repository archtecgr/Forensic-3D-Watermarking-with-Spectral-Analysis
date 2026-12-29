"""Candidate D0.1 operator, registration and cross-object pilot (no watermark)."""
from __future__ import annotations
import argparse, csv, json, sys, time
from pathlib import Path
import numpy as np
import trimesh
from scipy.spatial.transform import Rotation

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from mesh_io import load_mesh
from research.topology_resilient.candidate_d01 import (
    compute_heat_descriptor_d01 as compute_heat_descriptor,
    compare_heat_descriptors_registered_d01 as compare_heat_descriptors_registered,
)

OPERATORS=("cotangent","intrinsic_delaunay")


def _pose(vertices,seed):
    rng=np.random.default_rng(seed)
    rotation=Rotation.from_rotvec(rng.normal(size=3)).as_matrix()
    scale=float(rng.uniform(.65,1.8))
    translation=rng.uniform(-3.,3.,size=3)
    return scale*(np.asarray(vertices)@rotation.T)+translation


def run(args):
    out=Path(args.out); out.mkdir(parents=True,exist_ok=True)
    meshes={}; fields={}; rows=[]
    metadata={
        "protocol":"Candidate D0.1 operator/registration/discriminability pilot; no watermark embedding or detection",
        "objects":list(args.objects),"operators":list(OPERATORS),
        "sample_count":args.samples,"seed":args.seed,
        "registration":"area-centroid/RMS normalization + PCA frame sign hypotheses; all viable hypotheses retained",
        "cross_object_policy":"score only the geometrically lowest-residual PCA hypothesis; never select pose by descriptor score",
    }
    for oid in args.objects:
        vertices,faces=load_mesh(Path(args.input_dir)/f"object_{oid:02d}.obj")
        vertices=np.asarray(vertices,dtype=np.float64); faces=np.asarray(faces,dtype=np.int64)
        meshes[oid]=(vertices,faces)
        for operator in OPERATORS:
            start=time.perf_counter()
            field=compute_heat_descriptor(vertices,faces,operator=operator)
            fields[(oid,operator)]=field
            rows.append({"kind":"descriptor_build","object_a":oid,"object_b":oid,
                         "operator":operator,"vertices_a":len(vertices),"faces_a":len(faces),
                         "build_seconds":round(time.perf_counter()-start,4),"status":"ok"})
        mesh=trimesh.Trimesh(vertices=vertices,faces=faces,process=False)
        points,face_ids=trimesh.sample.sample_surface(mesh,int(args.samples),seed=int(args.seed+oid))
        bary=trimesh.triangles.points_to_barycentric(mesh.triangles[face_ids],points)
        cot=np.einsum("ij,ij->i",fields[(oid,"cotangent")][faces[face_ids]],bary)
        idt=np.einsum("ij,ij->i",fields[(oid,"intrinsic_delaunay")][faces[face_ids]],bary)
        rows.append({"kind":"same_surface_operator_agreement","object_a":oid,"object_b":oid,
                     "operator":"cotangent_vs_intrinsic_delaunay",
                     "conservative_descriptor_correlation":float(np.corrcoef(cot,idt)[0,1]),
                     "sample_count":int(args.samples),"sufficient_bidirectional_coverage":True,
                     "reference_to_candidate_coverage":1.0,"candidate_to_reference_coverage":1.0,
                     "status":"ok"})
        posed=_pose(vertices,args.seed+1000+oid)
        for operator in OPERATORS:
            # Reuse the scalar values because a rigid pose and uniform scale preserve them;
            # this panel isolates registration and transfer rather than recomputing the field.
            registered=compare_heat_descriptors_registered(
                vertices,faces,fields[(oid,operator)],posed,faces,fields[(oid,operator)],
                sample_count=args.samples,seed=args.seed+2000+oid,
                max_projection_distance_over_mean_edge=.03,
                max_registration_samples=500,registration_method="pca")
            best=min(registered["hypotheses"],key=lambda x:x["registration_residual_normalized"])
            rows.append({"kind":"known_pose_registration","object_a":oid,"object_b":oid,
                "operator":operator,"registration_hypothesis_count":registered["registration_hypothesis_count"],
                "registration_residual_normalized":best["registration_residual_normalized"],
                "conservative_descriptor_correlation":best["conservative_descriptor_correlation"],
                "reference_to_candidate_coverage":best["reference_to_candidate_coverage"],
                "candidate_to_reference_coverage":best["candidate_to_reference_coverage"],
                "sufficient_bidirectional_coverage":best["sufficient_bidirectional_coverage"],
                "status":"ok"})

    # Unrelated-object controls: pose is selected by geometry before field scoring.
    for i,oid_a in enumerate(args.objects):
        for oid_b in args.objects[i+1:]:
            va,fa=meshes[oid_a]; vb,fb=meshes[oid_b]
            registered=compare_heat_descriptors_registered(
                va,fa,fields[(oid_a,"cotangent")],vb,fb,fields[(oid_b,"cotangent")],
                sample_count=args.samples,seed=args.seed+oid_a*100+oid_b,
                max_projection_distance_over_mean_edge=.03,max_registration_samples=500,
                registration_method="pca",retain_all_hypotheses=False)
            best=registered["hypotheses"][0]
            rows.append({"kind":"unrelated_object_control","object_a":oid_a,"object_b":oid_b,
                "operator":"cotangent","registration_hypothesis_count":registered["registration_hypothesis_count"],
                "registration_residual_normalized":best["registration_residual_normalized"],
                "conservative_descriptor_correlation":best["conservative_descriptor_correlation"],
                "reference_to_candidate_coverage":best["reference_to_candidate_coverage"],
                "candidate_to_reference_coverage":best["candidate_to_reference_coverage"],
                "sufficient_bidirectional_coverage":best["sufficient_bidirectional_coverage"],
                "status":"ok"})
    metadata["row_count"]=len(rows)
    metadata["errors"]=[row for row in rows if row.get("status")!="ok"]
    jp=out/"candidate-d01-results.json"; cp=out/"candidate-d01-results.csv"
    jp.write_text(json.dumps({"metadata":metadata,"rows":rows},indent=2,sort_keys=True),encoding="utf-8")
    columns=sorted({key for row in rows for key in row})
    with cp.open("w",newline="",encoding="utf-8") as stream:
        writer=csv.DictWriter(stream,fieldnames=columns); writer.writeheader(); writer.writerows(rows)
    print(json.dumps({"json":str(jp),"csv":str(cp),"rows":len(rows),"errors":len(metadata["errors"])},indent=2))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir",required=True)
    parser.add_argument("--out",default="candidate-d01-results")
    parser.add_argument("--objects",nargs="+",type=int,default=[3,5,10])
    parser.add_argument("--samples",type=int,default=300)
    parser.add_argument("--seed",type=int,default=20261230)
    run(parser.parse_args())


if __name__=="__main__":
    main()
