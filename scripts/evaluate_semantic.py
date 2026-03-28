# Evaluate repair results using P-vs-P semantic comparison.

import os
import sys
import json
import argparse

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_DIR = os.path.dirname(_THIS_DIR)
sys.path.insert(0, _PROJECT_DIR)

from protocase.casebase import DB_KEY_TO_NAME
from protocase.semantic_check import compare_p_files

BENCH = os.path.join(_PROJECT_DIR, 'benchmarks')

FRONT_10 = {'Example', 'NSPK', 'Toy', 'NSSK', 'Yahalom', 'Kao-Chow',
            'CCITT-X509', 'Woo-Lam', 'sigfox', 'LAK06'}

BACK_8 = {'Denning-Sacco', 'Otway-Rees', 'Naxos', 'SSH', 'EDHOC',
           'KEMTLS', 'SPLICE', 'Neuman-Stubblebine'}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--repair-dir', required=True,
                        help='Directory with repair output (Name/Name.spthy)')
    parser.add_argument('--json', default=None,
                        help='Optional: save results to JSON file')
    args = parser.parse_args()

    repair_dir = args.repair_dir
    if not os.path.isabs(repair_dir):
        repair_dir = os.path.join(_PROJECT_DIR, repair_dir)

    results = []

    print(f"{'Protocol':22s} {'Group':7s} {'PS':4s} {'Semantic':10s} "
          f"{'Events':12s} {'Missing':30s}")
    print("=" * 90)

    for key, name in sorted(DB_KEY_TO_NAME.items(), key=lambda x: x[1]):
        gt_path = os.path.join(BENCH, f'{name}-P.spthy')
        if not os.path.exists(gt_path):
            continue

        rep_path = os.path.join(repair_dir, name, f'{name}.spthy')
        if not os.path.exists(rep_path):
            rep_path = os.path.join(repair_dir, name, f'{name}-P.spthy')
        if not os.path.exists(rep_path):
            print(f"{name:22s} {'':7s} {'--':4s} {'NO OUTPUT':10s}")
            results.append({"protocol": name, "group": "front" if name in FRONT_10 else "back",
                           "has_output": False})
            continue

        with open(gt_path, encoding='utf-8') as f:
            gt = f.read()
        with open(rep_path, encoding='utf-8') as f:
            rep = f.read()

        result_json_path = os.path.join(repair_dir, name, f'{name}_result.json')
        parse_ok = "?"
        prove_info = ""
        if os.path.exists(result_json_path):
            with open(result_json_path, encoding='utf-8') as f:
                rj = json.load(f)
            parse_ok = "OK" if rj.get("parse_ok") else "FAIL"
            if "prove" in rj:
                p = rj["prove"]
                if p.get("timeout"):
                    prove_info = "T/O"
                else:
                    prove_info = f"{p['verified']}v/{p['falsified']}f"

        sem = compare_p_files(gt, rep, name)
        group = "front" if name in FRONT_10 else "back"

        missing_str = ""
        if not sem["semantic_ok"]:
            parts = []
            for r in sem["per_role"]:
                if r["missing"]:
                    evts = [e[0] for e in r["missing"]]
                    parts.append(f"{r['role']}:{','.join(evts)}")
            missing_str = " ".join(parts)

        sem_status = "OK" if sem["semantic_ok"] else "MISS"
        events_str = f"{sem['total_matched']}/{sem['total_gt']}"
        if prove_info:
            events_str += f" [{prove_info}]"

        print(f"{name:22s} {group:7s} {parse_ok:4s} {sem_status:10s} "
              f"{events_str:12s} {missing_str:30s}")

        results.append({
            "protocol": name,
            "group": group,
            "has_output": True,
            "parse_ok": parse_ok == "OK",
            "semantic_ok": sem["semantic_ok"],
            "total_gt": sem["total_gt"],
            "total_matched": sem["total_matched"],
            "total_missing": sem["total_missing"],
            "total_extra": sem["total_extra"],
            "per_role": sem["per_role"],
            "prove": prove_info,
        })

    print("=" * 90)
    front = [r for r in results if r.get("group") == "front" and r.get("has_output")]
    back = [r for r in results if r.get("group") == "back" and r.get("has_output")]

    f_ps = sum(1 for r in front if r.get("parse_ok"))
    f_sem = sum(1 for r in front if r.get("semantic_ok"))
    b_ps = sum(1 for r in back if r.get("parse_ok"))
    b_sem = sum(1 for r in back if r.get("semantic_ok"))

    print(f"\nFront 10 (correct):  PS={f_ps}/{len(front)}  Semantic={f_sem}/{len(front)}")
    print(f"Back 8 (injected):   PS={b_ps}/{len(back)}  Semantic={b_sem}/{len(back)}")
    print(f"Total:               PS={f_ps+b_ps}/{len(front)+len(back)}  "
          f"Semantic={f_sem+b_sem}/{len(front)+len(back)}")

    if args.json:
        out_path = args.json if os.path.isabs(args.json) else os.path.join(_PROJECT_DIR, args.json)
        with open(out_path, 'w', encoding='utf-8') as f:
            json.dump({"results": results, "summary": {
                "front_ps": f_ps, "front_sem": f_sem, "front_total": len(front),
                "back_ps": b_ps, "back_sem": b_sem, "back_total": len(back),
            }}, f, indent=2, ensure_ascii=False)
        print(f"\nResults saved to: {out_path}")

if __name__ == "__main__":
    main()
