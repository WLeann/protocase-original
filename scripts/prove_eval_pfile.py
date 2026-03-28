# Prove-level SE evaluation using P-file ground truth lemmas.

import os
import re
import sys
import json
import subprocess
import tempfile
import argparse
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_DIR = os.path.dirname(_SCRIPT_DIR)
sys.path.insert(0, _PROJECT_DIR)
_BENCHMARK_DIR = os.path.join(_PROJECT_DIR, "benchmarks")

PROTOCOLS = [
    'CCITT-X509', 'Denning-Sacco', 'EDHOC', 'Example', 'KEMTLS',
    'Kao-Chow', 'LAK06', 'NSPK', 'NSSK', 'Naxos',
    'Neuman-Stubblebine', 'Otway-Rees', 'SPLICE', 'SSH',
    'Toy', 'Woo-Lam', 'Yahalom', 'sigfox',
]

def extract_pfile_lemmas(p_content: str) -> tuple:
    lemmas = []
    restrictions = []
    gt_info = {}

    for m in re.finditer(
        r'(restriction\s+\w+\s*:[\s\S]*?"[^"]*")',
        p_content
    ):
        restrictions.append(m.group(1).strip())

    lemma_starts = [m.start() for m in re.finditer(r'^lemma\s', p_content, re.MULTILINE)]
    end_pos = len(p_content)
    end_m = re.search(r'^\s*end\s*$', p_content, re.MULTILINE)
    if end_m:
        end_pos = end_m.start()

    for idx, start in enumerate(lemma_starts):
        upper = lemma_starts[idx + 1] if idx + 1 < len(lemma_starts) else end_pos
        block = p_content[start:upper]

        name_m = re.match(r'lemma\s+(\w+)', block)
        if not name_m:
            continue
        name = name_m.group(1)

        trace_type = "all-traces"
        if re.search(r'\bexists-trace\b', block):
            trace_type = "exists-trace"
        elif re.search(r'\ball-traces\b', block):
            trace_type = "all-traces"

        first_q = block.find('"')
        last_q = block.rfind('"')
        if first_q == -1 or first_q == last_q:
            continue
        lemma_text = block[:last_q + 1].rstrip()
        lemmas.append(lemma_text)
        gt_info[name] = trace_type

    return '\n\n'.join(lemmas), '\n\n'.join(restrictions), gt_info

def strip_lemmas_and_restrictions(content: str) -> str:
    end_m = re.search(r'^\s*end\s*$', content, re.MULTILINE)
    if not end_m:
        return content

    first = re.search(r'^(lemma|restriction)\s', content, re.MULTILINE)
    if first and first.start() < end_m.start():
        content = content[:first.start()] + '\n' + content[end_m.start():]

    content = re.sub(r'\n{3,}', '\n\n', content)
    return content

def inject_before_end(content: str, block: str) -> str:
    end_match = re.search(r'\bend\b\s*$', content, re.MULTILINE)
    if end_match:
        pos = end_match.start()
        content = content[:pos] + '\n' + block + '\n\n' + content[pos:]
    else:
        content += '\n' + block + '\nend\n'
    return content

def tamarin_run(content: str, timeout: int = 300, prove: bool = True) -> dict:
    with tempfile.NamedTemporaryFile(mode='w', suffix='.spthy', delete=False,
                                      encoding='utf-8') as f:
        f.write(content)
        tmp_path = f.name

    try:
        wsl_path = tmp_path.replace('\\', '/')
        if len(wsl_path) > 1 and wsl_path[1] == ':':
            drive = wsl_path[0].lower()
            wsl_path = f"/mnt/{drive}{wsl_path[2:]}"

        tamarin_bin = os.environ.get("TAMARIN_BIN", "tamarin-prover")
        maude_flag = os.environ.get("MAUDE_FLAG", "")
        maude_opt = f"--with-maude={maude_flag}" if maude_flag else ""
        flag = "--prove" if prove else "--parse-only"
        cmd = f'export PATH=$PATH && timeout {timeout} {tamarin_bin} {maude_opt} {flag} "{wsl_path}"'

        result = subprocess.run(
            ["wsl", "-e", "bash", "-c", cmd],
            capture_output=True, text=True, timeout=timeout + 30,
            encoding='utf-8', errors='replace'
        )
        output = result.stdout + result.stderr
        timed_out = result.returncode == 124

        lemmas = {}
        for m in re.finditer(
            r'(\w+)\s+\(([^)]+)\)\s*:\s*(verified|falsified)',
            output, re.MULTILINE
        ):
            lemmas[m.group(1)] = {
                "trace_type": m.group(2).strip(),
                "result": m.group(3),
            }

        loaded = "Theory loaded" in output or "analyzed:" in output.lower()
        wf_fail = ("wellformedness" in output.lower() and "failed" in output.lower()) or \
                  "not well-formed" in output.lower()

        return {
            "parse_ok": loaded or len(lemmas) > 0,
            "wf_ok": not wf_fail,
            "lemmas": lemmas,
            "timeout": timed_out,
            "returncode": result.returncode,
            "output_tail": output[-1000:] if output else "",
        }

    except subprocess.TimeoutExpired:
        return {"parse_ok": False, "wf_ok": False, "lemmas": {},
                "timeout": True, "returncode": -1, "output_tail": "TIMEOUT"}
    except Exception as e:
        return {"parse_ok": False, "wf_ok": False, "lemmas": {},
                "timeout": False, "returncode": -1, "output_tail": str(e)}
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

_gt_cache_lock = threading.Lock()

def get_gt_results(protocol: str, timeout: int = 300) -> dict:
    p_path = os.path.join(_BENCHMARK_DIR, f"{protocol}-P.spthy")
    with open(p_path, 'r', encoding='utf-8') as f:
        p_content = f.read()

    cache_path = os.path.join(_PROJECT_DIR, "prove_gt_cache.json")
    with _gt_cache_lock:
        cache = {}
        if os.path.exists(cache_path):
            with open(cache_path, 'r', encoding='utf-8') as f:
                cache = json.load(f)
        if protocol in cache:
            return cache[protocol]

    print(f"    [GT] Running P-file prove for {protocol}...")
    result = tamarin_run(p_content, timeout=timeout, prove=True)

    gt = {}
    for name, info in result["lemmas"].items():
        gt[name] = info["result"]

    with _gt_cache_lock:
        cache = {}
        if os.path.exists(cache_path):
            with open(cache_path, 'r', encoding='utf-8') as f:
                cache = json.load(f)
        cache[protocol] = gt
        with open(cache_path, 'w', encoding='utf-8') as f:
            json.dump(cache, f, indent=2)

    return gt

def evaluate_protocol(protocol: str, repaired_dir: str,
                      timeout: int = 300) -> dict:
    rep_path = os.path.join(repaired_dir, f"{protocol}.spthy")
    if not os.path.exists(rep_path):
        rep_path = os.path.join(repaired_dir, protocol, f"{protocol}.spthy")
    if not os.path.exists(rep_path):
        return {"protocol": protocol, "status": "missing"}

    p_path = os.path.join(_BENCHMARK_DIR, f"{protocol}-P.spthy")
    if not os.path.exists(p_path):
        return {"protocol": protocol, "status": "no_gt"}

    with open(rep_path, 'r', encoding='utf-8') as f:
        rep_content = f.read()
    with open(p_path, 'r', encoding='utf-8') as f:
        p_content = f.read()

    lemma_text, restriction_text, gt_info = extract_pfile_lemmas(p_content)
    n_lemmas = len(gt_info)

    if n_lemmas == 0:
        return {"protocol": protocol, "status": "no_lemmas"}

    stripped = strip_lemmas_and_restrictions(rep_content)
    inject_block = ""
    if restriction_text:
        inject_block += restriction_text + "\n\n"
    inject_block += lemma_text
    final = inject_before_end(stripped, inject_block)

    # Align event names with lemma references (e.g., SessionKey → SessionKeyI)
    try:
        from protocase.operators import op_align_event_names
        final = op_align_event_names(final)
    except Exception as e:
        print(f"  [{protocol}] OP_align warning: {e}")

    # Relocate misplaced Derived events (e.g., DerivedR after out → before out)
    try:
        from protocase.operators import op12_relocate_early_events
        final = op12_relocate_early_events(final, only_types=['derived'])
    except Exception as e:
        print(f"  [{protocol}] OP12 warning: {e}")

    parse_result = tamarin_run(final, timeout=60, prove=False)
    if not parse_result["parse_ok"]:
        return {
            "protocol": protocol,
            "status": "parse_fail",
            "n_lemmas": n_lemmas,
            "error": parse_result["output_tail"][-300:],
        }

    print(f"  [{protocol}] Proving ({n_lemmas} lemmas, timeout={timeout}s)...")
    prove_result = tamarin_run(final, timeout=timeout, prove=True)

    if prove_result["timeout"] and len(prove_result["lemmas"]) == 0:
        return {
            "protocol": protocol,
            "status": "timeout",
            "n_lemmas": n_lemmas,
        }

    gt_results = get_gt_results(protocol, timeout=timeout)

    rep_lemmas = prove_result["lemmas"]
    matches = 0
    mismatches = []
    missing = []

    for name in gt_info:
        if name in rep_lemmas and name in gt_results:
            rep_res = rep_lemmas[name]["result"]
            gt_res = gt_results[name]
            if rep_res == gt_res:
                matches += 1
            else:
                mismatches.append({
                    "lemma": name,
                    "gt": gt_res,
                    "rep": rep_res,
                })
        elif name in gt_results:
            missing.append(name)

    total_compared = matches + len(mismatches)
    # 0/0 = gt_unavailable, not pass
    if len(gt_results) == 0:
        all_match = False
        status = "gt_unavailable"
    else:
        all_match = (matches == total_compared == len(gt_results)) and len(missing) == 0
        status = "pass" if all_match else "fail"
    if prove_result["timeout"] and status not in ("gt_unavailable",):
        status = "partial_timeout"

    print(f"  [{protocol}] {matches}/{total_compared} match, "
          f"{len(mismatches)} mismatch, {len(missing)} missing → {status.upper()}")
    if mismatches:
        for mm in mismatches:
            print(f"    {mm['lemma']}: GT={mm['gt']} Rep={mm['rep']}")

    return {
        "protocol": protocol,
        "status": status,
        "n_lemmas": n_lemmas,
        "matches": matches,
        "mismatches": mismatches,
        "missing": missing,
        "total_compared": total_compared,
        "timeout": prove_result["timeout"],
        "rep_lemmas": {k: v["result"] for k, v in rep_lemmas.items()},
        "gt_lemmas": gt_results,
    }

def main():
    parser = argparse.ArgumentParser(description="Lemma-prove evaluation with P-file lemmas")
    parser.add_argument("repaired_dir", help="Directory with repaired .spthy files")
    parser.add_argument("--timeout", type=int, default=300,
                        help="Tamarin prove timeout per protocol (seconds)")
    parser.add_argument("--protocol", type=str, default=None,
                        help="Evaluate single protocol only")
    parser.add_argument("--output", type=str, default=None,
                        help="Custom output JSON path (default: prove_eval_results.json)")
    parser.add_argument("--parallel", "-j", type=int, default=1,
                        help="Number of parallel workers (default: 1, sequential)")
    args = parser.parse_args()

    repaired_dir = args.repaired_dir
    if not os.path.isabs(repaired_dir):
        repaired_dir = os.path.join(_PROJECT_DIR, repaired_dir)

    print(f"=== Lemma Prove Evaluation (P-file lemmas) ===")
    print(f"Repaired dir: {repaired_dir}")
    print(f"GT dir:       {_BENCHMARK_DIR}")
    print(f"Timeout:      {args.timeout}s")
    print(f"Workers:      {args.parallel}")
    print("=" * 60)

    protocols = [args.protocol] if args.protocol else PROTOCOLS
    results = {}

    counts = {"pass": 0, "fail": 0, "parse_fail": 0, "timeout": 0,
              "missing": 0, "no_lemmas": 0, "partial_timeout": 0, "gt_unavailable": 0}

    if args.parallel > 1:
        with ThreadPoolExecutor(max_workers=args.parallel) as executor:
            futures = {executor.submit(evaluate_protocol, proto, repaired_dir,
                                       timeout=args.timeout): proto
                       for proto in protocols}
            for future in as_completed(futures):
                proto = futures[future]
                result = future.result()
                results[proto] = result
                s = result["status"]
                counts[s] = counts.get(s, 0) + 1
    else:
        for proto in protocols:
            result = evaluate_protocol(proto, repaired_dir, timeout=args.timeout)
            results[proto] = result
            s = result["status"]
            counts[s] = counts.get(s, 0) + 1

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    total = len(protocols)
    print(f"PASS:           {counts['pass']}/{total}")
    print(f"FAIL:           {counts['fail']}/{total}")
    print(f"Parse fail:     {counts['parse_fail']}/{total}")
    print(f"Timeout:        {counts['timeout']}/{total}")
    print(f"Partial timeout:{counts['partial_timeout']}/{total}")
    print(f"Missing:        {counts['missing']}/{total}")
    print(f"No lemmas:      {counts['no_lemmas']}/{total}")
    print(f"GT unavailable: {counts['gt_unavailable']}/{total}")

    print(f"\n{'Protocol':<25} {'Status':<18} {'Match':<10} {'Details'}")
    print("-" * 80)
    for proto in protocols:
        r = results[proto]
        s = r["status"]
        if s in ("pass", "fail", "partial_timeout", "gt_unavailable"):
            match_str = f"{r['matches']}/{r['total_compared']}"
            detail = ""
            if r["mismatches"]:
                detail = "; ".join(f"{m['lemma']}:{m['gt']}→{m['rep']}" for m in r["mismatches"])
            if r["missing"]:
                detail += " missing:" + ",".join(r["missing"])
        else:
            match_str = "-"
            detail = r.get("error", "")[:60] if s == "parse_fail" else ""
        print(f"{proto:<25} {s:<18} {match_str:<10} {detail[:50]}")

    out_path = args.output if args.output else os.path.join(_PROJECT_DIR, "prove_eval_results.json")
    if not os.path.isabs(out_path):
        out_path = os.path.join(_PROJECT_DIR, out_path)
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump({"repaired_dir": repaired_dir, "results": results, "counts": counts},
                  f, indent=2, ensure_ascii=False)
    print(f"\nSaved to: {out_path}")

if __name__ == '__main__':
    main()
