# Run the full ProtoCase experiment (leave-one-out).

import os
import sys
import json
import time
import argparse

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_DIR = os.path.dirname(_THIS_DIR)
sys.path.insert(0, _PROJECT_DIR)

from protocase.casebase import DB_KEY_TO_NAME, load_case_base
from protocase.detect import detect_file
from protocase.repair import repair

def run_protocase(args):
    baseline_dir = args.baseline_dir or os.path.join(_PROJECT_DIR, "baseline_autoSM")
    output_dir = os.path.join(_PROJECT_DIR, "protocase",
                               f"repair_output{args.out_suffix}")

    os.makedirs(output_dir, exist_ok=True)

    case_base = load_case_base()
    results = {}
    summary = {"PS_OK": 0, "WF_OK": 0, "total": 0,
               "prove_verified": 0, "prove_falsified": 0, "prove_timeout": 0}

    for db_key, name in sorted(DB_KEY_TO_NAME.items(), key=lambda x: x[1]):
        if args.protocols and name not in args.protocols:
            continue

        spthy_path = os.path.join(baseline_dir, f"{name}.spthy")
        if not os.path.exists(spthy_path):
            spthy_path = os.path.join(baseline_dir, f"{name}-P.spthy")
        if not os.path.exists(spthy_path):
            print(f"  SKIP {name}: no baseline file")
            continue

        proto_output_dir = os.path.join(output_dir, name)
        os.makedirs(proto_output_dir, exist_ok=True)

        print(f"\n{'='*60}")
        print(f"  Protocol: {name}")
        print(f"{'='*60}")

        skip_phase1 = (args.ablation == "no-phase1")
        skip_phase2 = (args.ablation == "no-llm")
        skip_phase3 = (args.ablation == "no-template") or args.skip_phase3
        random_case = (args.ablation == "no-retrieve")

        t0 = time.time()
        result = repair(
            spthy_path, name,
            model=args.model,
            max_rounds=args.max_rounds,
            case_base=case_base,
            skip_phase1=skip_phase1,
            skip_phase2=skip_phase2,
            skip_phase3=skip_phase3,
            random_case=random_case,
            run_prove=args.prove,
            prove_timeout=args.prove_timeout,
            fixed_lemmas=args.fixed_lemmas,
            output_dir=proto_output_dir,
        )
        elapsed = time.time() - t0

        result_entry = {
            "protocol": name,
            "parse_ok": result["parse_ok"],
            "wf_ok": result["wf_ok"],
            "rounds": result["rounds"],
            "retrieved_case": result["retrieved_case"],
            "err_vector": result["err_vector"],
            "elapsed_s": round(elapsed, 1),
            "log": result["log"],
        }
        if "prove" in result:
            result_entry["prove"] = result["prove"]
        results[name] = result_entry

        summary["total"] += 1
        if result["parse_ok"]:
            summary["PS_OK"] += 1
        if result["wf_ok"]:
            summary["WF_OK"] += 1
        if "prove" in result:
            p = result["prove"]
            if p["timeout"]:
                summary["prove_timeout"] += 1
            else:
                summary["prove_verified"] += p["verified"]
                summary["prove_falsified"] += p["falsified"]

        result_path = os.path.join(proto_output_dir, f"{name}_result.json")
        with open(result_path, 'w', encoding='utf-8') as f:
            json.dump(result_entry, f, indent=2, ensure_ascii=False)

    experiment_results = {
        "method": "protocase",
        "model": args.model,
        "ablation": args.ablation or "none",
        "max_rounds": args.max_rounds,
        "summary": summary,
        "results": results,
    }

    results_path = os.path.join(output_dir, "experiment_results.json")
    with open(results_path, 'w', encoding='utf-8') as f:
        json.dump(experiment_results, f, indent=2, ensure_ascii=False)

    print(f"\n{'='*60}")
    print(f"  SUMMARY: PS_OK={summary['PS_OK']}/{summary['total']}  "
          f"WF_OK={summary['WF_OK']}/{summary['total']}")
    if args.prove:
        pv = summary['prove_verified']
        pf = summary['prove_falsified']
        pt = summary['prove_timeout']
        print(f"  PROVE: {pv} verified, {pf} falsified, {pt} timeout")
    print(f"  Results saved to: {results_path}")
    print(f"{'='*60}")

def run_rag(args):
    from protocase.llm import call_llm, extract_spthy
    from protocase.retrieve import retrieve

    baseline_dir = args.baseline_dir or os.path.join(_PROJECT_DIR, "new_baseline")
    output_dir = os.path.join(_PROJECT_DIR, "protocase",
                               f"repair_output{args.out_suffix}")

    os.makedirs(output_dir, exist_ok=True)

    case_base = load_case_base()
    results = {}
    summary = {"PS_OK": 0, "WF_OK": 0, "total": 0}

    for db_key, name in sorted(DB_KEY_TO_NAME.items(), key=lambda x: x[1]):
        spthy_path = os.path.join(baseline_dir, f"{name}.spthy")
        if not os.path.exists(spthy_path):
            spthy_path = os.path.join(baseline_dir, f"{name}-P.spthy")
        if not os.path.exists(spthy_path):
            print(f"  SKIP {name}: no baseline file")
            continue

        proto_output_dir = os.path.join(output_dir, name)
        os.makedirs(proto_output_dir, exist_ok=True)

        print(f"\n  RAG: {name}")

        with open(spthy_path, 'r', encoding='utf-8') as f:
            content = f.read()

        err_vector = detect_file(spthy_path)
        case_name, case_r_content, score = retrieve(
            err_vector, content, exclude_name=name, case_base=case_base
        )
        print(f"    Retrieved: {case_name} (score={score:.3f})")

        prompt = f"""You are a Tamarin prover expert. Below is a SAPIC+ protocol model that may have issues.
Fix any errors and make it a complete, working Tamarin model.
Use the reference model below as guidance for correct patterns.

## Model to fix:
```spthy
{content}
```

## Reference (similar protocol):
```spthy
{case_r_content}
```

Output the COMPLETE fixed .spthy file inside a ```spthy code block."""

        t0 = time.time()
        try:
            response = call_llm(prompt, model=args.model)
            repaired = extract_spthy(response)
        except Exception as e:
            repaired = content
            print(f"    LLM error: {e}")
        elapsed = time.time() - t0

        out_path = os.path.join(proto_output_dir, f"{name}.spthy")
        with open(out_path, 'w', encoding='utf-8') as f:
            f.write(repaired)

        from protocase.repair import _tamarin_check
        check = _tamarin_check(repaired, "parse")

        result_entry = {
            "protocol": name,
            "parse_ok": check["success"],
            "elapsed_s": round(elapsed, 1),
        }
        results[name] = result_entry

        summary["total"] += 1
        if check["success"]:
            summary["PS_OK"] += 1

        status = "PS-OK" if check["success"] else "PS-FAIL"
        print(f"    {status} ({elapsed:.1f}s)")

        result_path = os.path.join(proto_output_dir, f"{name}_result.json")
        with open(result_path, 'w', encoding='utf-8') as f:
            json.dump(result_entry, f, indent=2, ensure_ascii=False)

    experiment_results = {
        "method": "rag",
        "model": args.model,
        "summary": summary,
        "results": results,
    }

    results_path = os.path.join(output_dir, "experiment_results.json")
    with open(results_path, 'w', encoding='utf-8') as f:
        json.dump(experiment_results, f, indent=2, ensure_ascii=False)

    print(f"\n  RAG SUMMARY: PS_OK={summary['PS_OK']}/{summary['total']}")

def main():
    parser = argparse.ArgumentParser(description="Run ProtoCase experiment")
    parser.add_argument("--method", choices=["protocase", "rag"], default="protocase")
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument("--out-suffix", default="_deepseek_main")
    parser.add_argument("--max-rounds", type=int, default=3)
    parser.add_argument("--ablation", choices=["no-phase1", "no-retrieve", "no-llm", "no-template", None],
                        default=None)
    parser.add_argument("--protocols", nargs="*", help="Only run specific protocols")
    parser.add_argument("--skip-phase3", action="store_true", help="Skip Phase 3 template injection")
    parser.add_argument("--prove", action="store_true", help="Run Tamarin --prove after repair")
    parser.add_argument("--prove-timeout", type=int, default=300, help="Timeout for prove (seconds)")
    parser.add_argument("--fixed-lemmas", action="store_true",
                        help="Inject R-file ground truth lemmas instead of generated templates")
    parser.add_argument("--baseline-dir", default=None,
                        help="Custom baseline directory (files: Name.spthy or Name-P.spthy)")

    args = parser.parse_args()

    if args.method == "protocase":
        run_protocase(args)
    elif args.method == "rag":
        run_rag(args)

if __name__ == "__main__":
    main()
