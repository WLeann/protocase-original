# Prove-level SE evaluation using R-file ground truth lemmas.

import os
import re
import sys
import json
import subprocess
import tempfile
import argparse

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_DIR = os.path.dirname(_SCRIPT_DIR)
_BENCHMARK_DIR = os.path.join(_PROJECT_DIR, "benchmarks")
_PROTOCASE_DIR = os.path.join(_PROJECT_DIR, "protocase")

def _resolve_variant_dir(variant: str) -> str:
    if os.path.isdir(variant):
        return variant
    candidate = os.path.join(_PROTOCASE_DIR, f"repair_output_{variant}")
    if os.path.isdir(candidate):
        return candidate
    return None

ALL_PROTOCOLS = [
    "CCITT-X509", "Denning-Sacco", "EDHOC", "Example", "KEMTLS",
    "Kao-Chow", "LAK06", "NSPK", "NSSK", "Naxos",
    "Neuman-Stubblebine", "Otway-Rees", "SPLICE", "SSH",
    "Toy", "Woo-Lam", "Yahalom", "sigfox",
]

def extract_verification_block(r_content: str) -> str:
    blocks = []

    for m in re.finditer(
        r'(restriction\s+\w+\s*:.*?"[^"]*")',
        r_content, re.DOTALL
    ):
        blocks.append(m.group(1).strip())

    for m in re.finditer(
        r'(rule\s+(?:Reveal|Compromise)\w*(?:\[[^\]]*\])?\s*:.*?->\s*\[[^\]]*\])',
        r_content, re.DOTALL
    ):
        blocks.append(m.group(1).strip())

    for m in re.finditer(
        r'(lemma\s+(\w+).*?"[^"]*")',
        r_content, re.DOTALL
    ):
        name = m.group(2)
        if 'typing' in name.lower() or 'sources' in name.lower() or 'auto_' in name.lower():
            continue
        if '[reuse]' in m.group(1) and 'helping' in name.lower():
            continue
        blocks.append(m.group(1).strip())

    return '\n\n'.join(blocks)

def strip_verification(content: str) -> str:
    content = re.sub(
        r'lemma\s+\w+.*?"[^"]*"',
        '', content, flags=re.DOTALL
    )
    content = re.sub(
        r'restriction\s+\w+\s*:.*?"[^"]*"',
        '', content, flags=re.DOTALL
    )
    content = re.sub(
        r'rule\s+(?:Reveal|Compromise)\w*\s*(?:\[[^\]]*\])?\s*:.*?->\s*\[[^\]]*\]',
        '', content, flags=re.DOTALL
    )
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

def tamarin_prove(content: str, timeout: int = 300) -> dict:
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
        cmd = f'export PATH=$PATH && timeout {timeout} {tamarin_bin} {maude_opt} --prove "{wsl_path}"'

        result = subprocess.run(
            ["wsl", "-e", "bash", "-c", cmd],
            capture_output=True, text=True, timeout=timeout + 30,
            encoding='utf-8', errors='replace'
        )
        output = result.stdout + result.stderr
        timed_out = result.returncode == 124

        lemmas = {}
        for m in re.finditer(
            r'^\s*(\w+)\s+\(([^)]+)\)\s*:\s*(verified|falsified)',
            output, re.MULTILINE
        ):
            lemmas[m.group(1)] = {
                "trace_type": m.group(2),
                "result": m.group(3),
            }

        loaded = "Theory loaded" in output
        parse_ok = loaded
        wf_fail = ("wellformedness checks failed" in output
                   or "Process not well-formed" in output
                   or "not well-formed" in output.lower())
        verified = sum(1 for l in lemmas.values() if l["result"] == "verified")
        falsified = sum(1 for l in lemmas.values() if l["result"] == "falsified")

        return {
            "parse_ok": parse_ok,
            "wf_ok": parse_ok and not wf_fail,
            "lemmas": lemmas,
            "verified": verified,
            "falsified": falsified,
            "total": len(lemmas),
            "timeout": timed_out,
            "output": output,
        }

    except subprocess.TimeoutExpired:
        return {
            "parse_ok": False, "wf_ok": False,
            "lemmas": {}, "verified": 0, "falsified": 0, "total": 0,
            "timeout": True, "output": "TIMEOUT",
        }
    except Exception as e:
        return {
            "parse_ok": False, "wf_ok": False,
            "lemmas": {}, "verified": 0, "falsified": 0, "total": 0,
            "timeout": False, "output": str(e),
        }
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

def tamarin_parse(content: str, timeout: int = 60) -> dict:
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
        cmd = f'export PATH=$PATH && {tamarin_bin} {maude_opt} --parse-only "{wsl_path}"'

        result = subprocess.run(
            ["wsl", "-e", "bash", "-c", cmd],
            capture_output=True, text=True, timeout=timeout,
            encoding='utf-8', errors='replace'
        )
        output = result.stdout + result.stderr
        loaded = "Theory loaded" in output
        wf_fail = "wellformedness checks failed" in output

        return {
            "parse_ok": loaded,
            "wf_ok": loaded and not wf_fail,
            "output": output,
        }
    except Exception as e:
        return {"parse_ok": False, "wf_ok": False, "output": str(e)}
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

def evaluate_protocol(protocol_name: str, variant_dir: str,
                      prove_timeout: int = 300,
                      parse_only: bool = False) -> dict:
    gen_path = os.path.join(variant_dir, protocol_name, f"{protocol_name}.spthy")
    if not os.path.exists(gen_path):
        return {"protocol": protocol_name, "status": "missing"}

    r_path = os.path.join(_BENCHMARK_DIR, f"{protocol_name}-R.spthy")
    if not os.path.exists(r_path):
        return {"protocol": protocol_name, "status": "missing"}

    with open(gen_path, 'r', encoding='utf-8') as f:
        gen_content = f.read()
    with open(r_path, 'r', encoding='utf-8') as f:
        r_content = f.read()

    stripped = strip_verification(gen_content)
    verif_block = extract_verification_block(r_content)
    final = inject_before_end(stripped, verif_block)

    parse_result = tamarin_parse(final)
    if not parse_result["parse_ok"]:
        return {
            "protocol": protocol_name,
            "status": "parse_fail",
            "parse_ok": False,
            "wf_ok": False,
            "error_snippet": parse_result["output"][-500:] if parse_result["output"] else "",
        }

    if parse_only:
        return {
            "protocol": protocol_name,
            "status": "parse_ok",
            "parse_ok": True,
            "wf_ok": parse_result["wf_ok"],
        }

    print(f"  [{protocol_name}] Running Tamarin prove (timeout={prove_timeout}s)...")
    prove_result = tamarin_prove(final, timeout=prove_timeout)

    v = prove_result["verified"]
    f_ = prove_result["falsified"]
    t = prove_result["total"]

    if prove_result["timeout"]:
        if t > 0:
            print(f"  [{protocol_name}] TIMEOUT — partial: {v}/{t} verified, {f_}/{t} falsified")
        else:
            print(f"  [{protocol_name}] TIMEOUT ({prove_timeout}s)")
    elif not prove_result["wf_ok"]:
        print(f"  [{protocol_name}] WF-FAIL")
    else:
        print(f"  [{protocol_name}] {v}/{t} verified, {f_}/{t} falsified")

    status = "timeout" if prove_result["timeout"] else \
             "wf_fail" if (not prove_result["wf_ok"] and t == 0) else "proved"

    return {
        "protocol": protocol_name,
        "status": status,
        "parse_ok": prove_result["parse_ok"],
        "wf_ok": prove_result["wf_ok"],
        "lemmas": prove_result["lemmas"],
        "verified": v,
        "falsified": f_,
        "total": t,
        "timeout": prove_result["timeout"],
    }

def main():
    parser = argparse.ArgumentParser(description="Prove-level evaluation with R-file lemmas")
    parser.add_argument("--variant", required=True,
                        help="Variant to evaluate (e.g. deepseek_main, deepseek_no_llm)")
    parser.add_argument("--timeout", type=int, default=300,
                        help="Tamarin prove timeout per protocol (seconds)")
    parser.add_argument("--protocol", type=str, default=None,
                        help="Evaluate single protocol only")
    parser.add_argument("--parse-only", action="store_true",
                        help="Only check parse, skip prove")
    parser.add_argument("--output", type=str, default=None,
                        help="Output JSON file path")
    args = parser.parse_args()

    variant_dir = _resolve_variant_dir(args.variant)
    if not variant_dir:
        print(f"Cannot find variant directory for: {args.variant}")
        print(f"Pass a variant suffix (e.g. 'deepseek_main') or an absolute path.")
        sys.exit(1)

    print(f"=== Prove Evaluation: {args.variant} ===")
    print(f"Variant dir: {variant_dir}")
    print(f"Timeout: {args.timeout}s")
    print()

    if args.protocol:
        protocols = [args.protocol]
    else:
        protocols = ALL_PROTOCOLS

    results = {}
    summary = {"evaluated": 0, "missing": 0, "parse_fail": 0,
               "proved": 0, "timeout": 0, "total_verified": 0,
               "total_falsified": 0}

    for name in protocols:
        print(f"--- {name} ---")
        result = evaluate_protocol(name, variant_dir,
                                   prove_timeout=args.timeout,
                                   parse_only=args.parse_only)
        results[name] = result

        status = result.get("status", "unknown")
        if status == "missing":
            print(f"  MISSING")
            summary["missing"] += 1
        elif status == "parse_fail":
            print(f"  PARSE FAIL")
            summary["parse_fail"] += 1
            summary["evaluated"] += 1
        elif status == "timeout":
            summary["timeout"] += 1
            summary["evaluated"] += 1
        elif status in ("proved", "parse_ok"):
            summary["proved"] += 1
            summary["evaluated"] += 1
            summary["total_verified"] += result.get("verified", 0)
            summary["total_falsified"] += result.get("falsified", 0)
        print()

    print("=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Evaluated:  {summary['evaluated']}")
    print(f"Missing:    {summary['missing']}")
    print(f"Parse fail: {summary['parse_fail']}")
    print(f"Timeout:    {summary['timeout']}")
    print(f"Proved:     {summary['proved']}")
    print(f"Verified:   {summary['total_verified']}")
    print(f"Falsified:  {summary['total_falsified']}")
    print()

    print(f"{'Protocol':<25} {'Status':<12} {'V/F/T':<10}")
    print("-" * 50)
    for name in protocols:
        r = results[name]
        status = r.get("status", "?")
        if status == "proved":
            vft = f"{r['verified']}/{r['falsified']}/{r['total']}"
        else:
            vft = status
        print(f"{name:<25} {status:<12} {vft:<10}")

    output_path = args.output or os.path.join(
        _PROJECT_DIR, f"prove_eval_{args.variant}.json"
    )
    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump({"variant": args.variant, "summary": summary,
                    "results": results}, f, indent=2, ensure_ascii=False)
    print(f"\nResults saved to: {output_path}")

if __name__ == "__main__":
    main()
