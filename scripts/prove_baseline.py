# Inject R-file lemmas into raw baseline and prove.

import os
import sys
import json
import time
import argparse
import tempfile
import subprocess
import re

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_DIR = os.path.dirname(_THIS_DIR)
sys.path.insert(0, _PROJECT_DIR)

from protocase.casebase import DB_KEY_TO_NAME, load_case_base, extract_verification_block
from protocase.operators import op10b_remove_dead_rules, op13_fix_lemma_spacing

def _parse_lemma_results(output: str) -> dict:
    lemmas = {}
    for m in re.finditer(
        r'^\s*(\w+)\s+\(([^)]+)\)\s*:\s*(verified|falsified)',
        output, re.MULTILINE
    ):
        lemmas[m.group(1)] = {
            "trace_type": m.group(2),
            "result": m.group(3),
        }
    return lemmas

def _inject_before_end(content: str, block: str) -> str:
    m = re.search(r'\bend\b\s*$', content, re.MULTILINE)
    if m:
        return content[:m.start()] + block + "\n" + content[m.start():]
    return content + "\n" + block + "\nend\n"

def tamarin_run(content: str, mode: str = "prove", timeout: int = 300) -> dict:
    with tempfile.NamedTemporaryFile(mode='w', suffix='.spthy', delete=False,
                                      encoding='utf-8') as f:
        f.write(content)
        tmp_path = f.name

    try:
        wsl_path = tmp_path.replace('\\', '/')
        if wsl_path[1] == ':':
            drive = wsl_path[0].lower()
            wsl_path = f"/mnt/{drive}{wsl_path[2:]}"

        tamarin_bin = os.environ.get("TAMARIN_BIN", "tamarin-prover")
        maude_flag = os.environ.get("MAUDE_FLAG", "")
        maude_opt = f"--with-maude={maude_flag}" if maude_flag else ""

        parse_cmd = f'{tamarin_bin} {maude_opt} --parse-only "{wsl_path}"'
        full_cmd = f'export PATH=$PATH && {parse_cmd}'
        try:
            r = subprocess.run(
                ["wsl", "-e", "bash", "-c", full_cmd],
                capture_output=True, text=True, timeout=120,
                encoding='utf-8', errors='replace'
            )
            parse_ok = "Theory loaded" in (r.stdout + r.stderr)
        except subprocess.TimeoutExpired:
            return {"parse_ok": False, "prove": None, "error": "parse_timeout"}

        if not parse_ok:
            return {"parse_ok": False, "prove": None}

        if mode == "parse":
            return {"parse_ok": True, "prove": None}

        prove_cmd = f'{tamarin_bin} {maude_opt} --prove "{wsl_path}"'
        full_cmd = f'export PATH=$PATH && {prove_cmd}'
        try:
            r = subprocess.run(
                ["wsl", "-e", "bash", "-c", full_cmd],
                capture_output=True, text=True, timeout=timeout,
                encoding='utf-8', errors='replace'
            )
            output = r.stdout + r.stderr
            lemmas = _parse_lemma_results(output)
            verified = sum(1 for l in lemmas.values() if l["result"] == "verified")
            falsified = sum(1 for l in lemmas.values() if l["result"] == "falsified")
            return {
                "parse_ok": True,
                "prove": {
                    "verified": verified,
                    "falsified": falsified,
                    "total": len(lemmas),
                    "timeout": False,
                    "lemmas": lemmas,
                },
            }
        except subprocess.TimeoutExpired:
            return {
                "parse_ok": True,
                "prove": {"verified": 0, "falsified": 0, "total": 0, "timeout": True},
            }
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline-dir", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--prove-timeout", type=int, default=300)
    args = parser.parse_args()

    baseline_dir = os.path.join(_PROJECT_DIR, args.baseline_dir)
    if not os.path.isdir(baseline_dir):
        baseline_dir = args.baseline_dir

    case_base = load_case_base()
    vblocks = {}
    for cname, case in case_base.items():
        vb = extract_verification_block(case["r_content"])
        if vb.strip():
            vblocks[cname] = vb

    results = {}
    summary = {"parse_ok": 0, "parse_ok_with_lemma": 0,
               "prove_verified": 0, "prove_falsified": 0,
               "prove_timeout": 0, "total": 0}

    spthy_files = sorted([f for f in os.listdir(baseline_dir) if f.endswith('.spthy')])

    for fname in spthy_files:
        name = fname.replace('.spthy', '').replace('-P', '')
        filepath = os.path.join(baseline_dir, fname)

        print(f"\n  {name}: ", end="", flush=True)

        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()

        vb = vblocks.get(name, "")
        if not vb:
            print(f"NO R-FILE LEMMAS, skip", flush=True)
            results[name] = {"parse_ok": None, "prove": None, "note": "no R-file lemmas"}
            summary["total"] += 1
            continue

        injected = _inject_before_end(content, "\n" + vb + "\n")
        injected = op10b_remove_dead_rules(injected)
        injected = op13_fix_lemma_spacing(injected)

        t0 = time.time()
        result = tamarin_run(injected, mode="prove", timeout=args.prove_timeout)
        elapsed = time.time() - t0

        result["elapsed_s"] = round(elapsed, 1)
        results[name] = result
        summary["total"] += 1

        if result["parse_ok"]:
            summary["parse_ok"] += 1
            p = result["prove"]
            if p["timeout"]:
                summary["prove_timeout"] += 1
                print(f"PS=OK TIMEOUT ({elapsed:.0f}s)", flush=True)
            else:
                summary["prove_verified"] += p["verified"]
                summary["prove_falsified"] += p["falsified"]
                summary["parse_ok_with_lemma"] += 1
                print(f"PS=OK {p['verified']}v/{p['falsified']}f ({elapsed:.0f}s)", flush=True)
        else:
            print(f"PS=FAIL ({elapsed:.0f}s)", flush=True)

    out_path = os.path.join(_PROJECT_DIR, args.out)
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump({"summary": summary, "results": results}, f, indent=2, ensure_ascii=False)

    print(f"\n  SUMMARY: PS_OK={summary['parse_ok']}/{summary['total']}")
    print(f"  PROVE: {summary['prove_verified']}v, {summary['prove_falsified']}f, {summary['prove_timeout']} timeout")
    print(f"  Saved to: {out_path}")

if __name__ == "__main__":
    main()
