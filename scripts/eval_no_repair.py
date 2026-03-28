# Evaluate baseline .spthy files without any repair.

import json
import os
import sys
import re

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE_DIR = os.path.join(BASE_DIR, "new_baseline")
BENCHMARK_DIR = os.path.join(BASE_DIR, "benchmarks")
OUTPUT_PATH = os.path.join(BASE_DIR, "protocase", "no_repair_se_baseline.json")

sys.path.insert(0, BASE_DIR)

from protocase.semantic_check import compare_p_files, parse_p_events

def check_parse(content: str) -> bool:
    try:
        roles = parse_p_events(content)
        return any(len(evts) > 0 for evts in roles.values())
    except Exception:
        return False

def main():
    baseline_files = sorted(
        f for f in os.listdir(BASELINE_DIR) if f.endswith(".spthy")
    )

    print(f"Found {len(baseline_files)} baseline files in {BASELINE_DIR}")

    results = []

    for bf in baseline_files:
        protocol = bf.replace(".spthy", "")
        baseline_path = os.path.join(BASELINE_DIR, bf)
        gt_path = os.path.join(BENCHMARK_DIR, f"{protocol}-P.spthy")

        print(f"\n{'='*60}")
        print(f"Protocol: {protocol}")

        with open(baseline_path, "r", encoding="utf-8") as f:
            baseline_content = f.read()

        if not os.path.exists(gt_path):
            print(f"  WARNING: No GT P-file found at {gt_path}")
            results.append({
                "protocol": protocol,
                "parse_ok": False,
                "semantic_ok": False,
                "error": "No GT P-file found",
                "total_gt": 0,
                "total_matched": 0,
                "total_missing": 0,
                "total_extra": 0,
                "per_role": [],
            })
            continue

        with open(gt_path, "r", encoding="utf-8") as f:
            gt_content = f.read()

        parse_ok = check_parse(baseline_content)
        print(f"  Parse OK: {parse_ok}")

        if not parse_ok:
            results.append({
                "protocol": protocol,
                "parse_ok": False,
                "semantic_ok": False,
                "total_gt": 0,
                "total_matched": 0,
                "total_missing": 0,
                "total_extra": 0,
                "per_role": [],
            })
            continue

        result = compare_p_files(gt_content, baseline_content, protocol)

        per_role_out = []
        for r in result["per_role"]:
            per_role_out.append({
                "role": r["role"],
                "gt_events": r["gt_events"],
                "repaired_events": r["repaired_events"],
                "missing": [e[0] for e in r["missing"]],
                "extra": [e[0] for e in r["extra"]],
                "n_gt": len(r["gt_events"]),
                "n_matched": len(r["gt_events"]) - len(r["missing"]),
                "n_missing": len(r["missing"]),
                "n_extra": len(r["extra"]),
            })

        entry = {
            "protocol": protocol,
            "parse_ok": parse_ok,
            "semantic_ok": result["semantic_ok"],
            "total_gt": result["total_gt"],
            "total_matched": result["total_matched"],
            "total_missing": result["total_missing"],
            "total_extra": result["total_extra"],
            "per_role": per_role_out,
        }
        results.append(entry)

        print(f"  Semantic OK: {result['semantic_ok']}")
        print(f"  Events: {result['total_matched']}/{result['total_gt']} matched, "
              f"{result['total_missing']} missing, {result['total_extra']} extra")
        if result["details"]:
            for line in result["details"].split("\n"):
                print(f"  {line}")

    n_total = len(results)
    n_parse_ok = sum(1 for r in results if r["parse_ok"])
    n_semantic_ok = sum(1 for r in results if r["semantic_ok"])
    total_gt_all = sum(r["total_gt"] for r in results)
    total_matched_all = sum(r["total_matched"] for r in results)
    total_missing_all = sum(r["total_missing"] for r in results)
    total_extra_all = sum(r["total_extra"] for r in results)

    summary = {
        "total_protocols": n_total,
        "parse_ok": n_parse_ok,
        "semantic_ok": n_semantic_ok,
        "total_gt_events": total_gt_all,
        "total_matched_events": total_matched_all,
        "total_missing_events": total_missing_all,
        "total_extra_events": total_extra_all,
    }

    output = {
        "description": "No-repair SE baseline: new_baseline vs benchmarks P-files (GT)",
        "summary": summary,
        "results": results,
    }

    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)

    print(f"\n{'='*60}")
    print(f"SUMMARY")
    print(f"  Protocols: {n_total}")
    print(f"  Parse OK:  {n_parse_ok}/{n_total}")
    print(f"  Semantic OK: {n_semantic_ok}/{n_total}")
    print(f"  Total events: {total_matched_all}/{total_gt_all} matched, "
          f"{total_missing_all} missing, {total_extra_all} extra")
    print(f"\nResults saved to: {OUTPUT_PATH}")

if __name__ == "__main__":
    main()
