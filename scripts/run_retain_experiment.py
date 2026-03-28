# Sequential retain experiment with quality-gated case base growth.

import os
import sys
import json
import time
import random
import argparse

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_DIR = os.path.dirname(_THIS_DIR)
sys.path.insert(0, _PROJECT_DIR)

from protocase.casebase import DB_KEY_TO_NAME, load_case_base, retain_case
from protocase.detect import detect_file
from protocase.repair import repair
from protocase.semantic_check import semantic_diff

ALL_PROTOCOLS = sorted(set(DB_KEY_TO_NAME.values()) - {"EMV"})
_BENCHMARK_DIR = os.path.join(_PROJECT_DIR, "benchmarks")

def get_gt_content(name: str) -> str:
    p_path = os.path.join(_BENCHMARK_DIR, f"{name}-P.spthy")
    if os.path.exists(p_path):
        with open(p_path, 'r', encoding='utf-8') as f:
            return f.read()
    return ""

def get_gt_r_content(name: str) -> str:
    r_path = os.path.join(_BENCHMARK_DIR, f"{name}-R.spthy")
    if os.path.exists(r_path):
        with open(r_path, 'r', encoding='utf-8') as f:
            return f.read()
    return ""

def check_esm(repaired_content: str, name: str) -> bool:
    r_content = get_gt_r_content(name)
    if not r_content:
        return False
    diff = semantic_diff(repaired_content, r_content)
    return diff.get("ok", False)

def run_single_order(order: list, args, enable_retain: bool,
                     run_label: str = "") -> dict:
    baseline_dir = args.baseline_dir or os.path.join(_PROJECT_DIR, "new_baseline")

    suffix = "retain" if enable_retain else "no_retain"
    output_base = os.path.join(_PROJECT_DIR, "protocase",
                                f"repair_output_{suffix}_{run_label}")
    os.makedirs(output_base, exist_ok=True)

    case_base = load_case_base()
    initial_cb_size = len(case_base)
    results = {}
    retained_count = 0

    for idx, name in enumerate(order):
        spthy_path = os.path.join(baseline_dir, f"{name}.spthy")
        if not os.path.exists(spthy_path):
            spthy_path = os.path.join(baseline_dir, f"{name}-P.spthy")
        if not os.path.exists(spthy_path):
            print(f"  SKIP {name}: no baseline file")
            continue

        cb_size = len(case_base)
        n_retained = cb_size - initial_cb_size
        print(f"  [{idx+1}/{len(order)}] {name} "
              f"(CB={cb_size}, +{n_retained} retained)")

        proto_out = os.path.join(output_base, name)
        os.makedirs(proto_out, exist_ok=True)

        t0 = time.time()
        result = repair(
            spthy_path, name,
            model=args.model,
            max_rounds=3,
            case_base=case_base,
            skip_phase1=False,
            skip_phase2=False,
            skip_phase3=True,   # no lemma
            fixed_lemmas=True,  # missing-event detection
            enable_retain=False, # handled manually with ESM gate below
            output_dir=proto_out,
        )
        elapsed = time.time() - t0

        parse_ok = result.get("parse_ok", False)
        retrieved = result.get("retrieved_case", "")
        repaired_content = result.get("content", "")

        esm_ok = False
        if parse_ok and repaired_content:
            esm_ok = check_esm(repaired_content, name)

        if enable_retain and esm_ok:
            err_vector = detect_file(spthy_path)
            retain_case(case_base, name, repaired_content,
                        err_vector=err_vector)
            retained_count += 1
            print(f"    ESM-PASS → RETAINED (total: {retained_count})")
        elif parse_ok:
            print(f"    PS-OK, ESM-{'PASS' if esm_ok else 'FAIL'}"
                  f"{'' if enable_retain else ''}")
        else:
            print(f"    PS-FAIL")

        is_retained_case = retrieved and retrieved.endswith("_retained")

        results[name] = {
            "parse_ok": parse_ok,
            "esm_ok": esm_ok,
            "elapsed_s": round(elapsed, 1),
            "retrieved_case": retrieved,
            "retrieved_is_retained": is_retained_case,
            "case_base_size": len(case_base),
        }

    return {
        "order": order,
        "enable_retain": enable_retain,
        "output_dir": output_base,
        "n_retained": retained_count,
        "esm_pass": sum(1 for r in results.values() if r["esm_ok"]),
        "parse_pass": sum(1 for r in results.values() if r["parse_ok"]),
        "total": len(results),
        "n_retrieved_retained": sum(
            1 for r in results.values() if r["retrieved_is_retained"]),
        "results": results,
    }

def main():
    parser = argparse.ArgumentParser(
        description="ProtoCase sequential retain experiment")
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument("--baseline-dir", default=None)
    parser.add_argument("--mode", choices=["retain", "no-retain", "both"],
                        default="both",
                        help="retain, no-retain, or both (paired comparison)")
    parser.add_argument("--num-orderings", type=int, default=3,
                        help="Number of random orderings to run")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    all_results = []

    for run_i in range(args.num_orderings):
        order = list(ALL_PROTOCOLS)
        rng.shuffle(order)
        label = f"run{run_i+1}"

        if args.mode in ("retain", "both"):
            print(f"\n{'='*60}")
            print(f"  RUN {run_i+1}/{args.num_orderings} — WITH RETAIN")
            print(f"  Order: {' → '.join(order[:5])}...")
            print(f"{'='*60}")
            r_retain = run_single_order(order, args, enable_retain=True,
                                         run_label=f"{label}_retain")
            all_results.append(r_retain)

            print(f"\n  Result: ESM={r_retain['esm_pass']}/{r_retain['total']}, "
                  f"retained={r_retain['n_retained']}, "
                  f"retrieved_retained={r_retain['n_retrieved_retained']}")

        if args.mode in ("no-retain", "both"):
            print(f"\n{'='*60}")
            print(f"  RUN {run_i+1}/{args.num_orderings} — WITHOUT RETAIN")
            print(f"  Order: {' → '.join(order[:5])}...")
            print(f"{'='*60}")
            r_no = run_single_order(order, args, enable_retain=False,
                                     run_label=f"{label}_no_retain")
            all_results.append(r_no)

            print(f"\n  Result: ESM={r_no['esm_pass']}/{r_no['total']}")

    out_path = os.path.join(_PROJECT_DIR, "protocase", "retain_experiment",
                             "retain_experiment_results.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(all_results, f, indent=2, ensure_ascii=False)

    print(f"\n{'='*60}")
    print(f"  ALL RESULTS SAVED: {out_path}")
    print(f"  Repaired models saved to protocase/repair_output_*")
    print(f"  Run prove_eval_pfile.py on each output dir for SE evaluation")
    print(f"{'='*60}")

if __name__ == "__main__":
    main()
