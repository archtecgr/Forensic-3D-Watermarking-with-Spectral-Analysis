"""One-object pilot for independent VTK quadric-error decimation transfer."""
from __future__ import annotations
import argparse, csv, json, sys, time
from pathlib import Path
import numpy as np
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from mesh_io import load_mesh
from research.topology_resilient.candidate_d01 import compute_heat_descriptor_d01 as compute_heat_descriptor
from research.topology_resilient.heat_descriptor import compare_heat_descriptors
from research.topology_resilient.remeshing import quadric_decimate


def run(args):
    vertices,faces=load_mesh(Path(args.input_dir)/f"object_{args.object:02d}.obj")
    start=time.perf_counter(); reference=compute_heat_descriptor(vertices,faces,operator="cotangent")
    reference_seconds=time.perf_counter()-start
    start=time.perf_counter(); qv,qf=quadric_decimate(vertices,faces,target_reduction=args.reduction)
    decimation_seconds=time.perf_counter()-start
    start=time.perf_counter(); candidate=compute_heat_descriptor(qv,qf,operator="cotangent")
    candidate_seconds=time.perf_counter()-start
    metrics=compare_heat_descriptors(
        vertices,faces,reference,qv,qf,candidate,
        sample_count=args.samples,seed=args.seed,
        max_projection_distance_over_mean_edge=args.max_projection_distance)
    result={
        "object_id":args.object,
        "method":"VTK vtkQuadricDecimation (quadric-error edge collapse)",
        "target_reduction":args.reduction,
        "source_vertices":len(vertices),"source_faces":len(faces),
        "candidate_vertices":len(qv),"candidate_faces":len(qf),
        "reference_descriptor_seconds":round(reference_seconds,4),
        "decimation_seconds":round(decimation_seconds,4),
        "candidate_descriptor_seconds":round(candidate_seconds,4),
        "projection_method":"exact closest-triangle surface projection",
        **metrics,
    }
    out=Path(args.out); out.mkdir(parents=True,exist_ok=True)
    jp=out/f"candidate-d01-qem-object-{args.object:02d}.json"
    cp=out/f"candidate-d01-qem-object-{args.object:02d}.csv"
    jp.write_text(json.dumps(result,indent=2,sort_keys=True),encoding="utf-8")
    with cp.open("w",newline="",encoding="utf-8") as stream:
        writer=csv.DictWriter(stream,fieldnames=sorted(result)); writer.writeheader(); writer.writerow(result)
    print(json.dumps({"json":str(jp),"csv":str(cp),"result":result},indent=2))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir",required=True)
    parser.add_argument("--out",default="candidate-d01-qem-results")
    parser.add_argument("--object",type=int,required=True)
    parser.add_argument("--reduction",type=float,default=.5)
    parser.add_argument("--samples",type=int,default=300)
    parser.add_argument("--seed",type=int,default=20261230)
    parser.add_argument("--max-projection-distance",type=float,default=.15)
    run(parser.parse_args())


if __name__=="__main__":
    main()
