# Main CBR repair pipeline.

import os
import re
import subprocess
import tempfile
from collections import Counter

from protocase.detect import detect
from protocase.casebase import (load_case_base, extract_verification_block,
                                 extract_event_signatures,
                                 filter_event_signatures_for_sapic,
                                 extract_rule_context,
                                 retain_case)
from protocase.retrieve import retrieve
from protocase.operators import (phase1, phase3_cleanup, post_phase3_cleanup,
                                 op7_fix_unbound_event_vars,
                                 check_process_bindings)
from protocase.phase2 import phase2
from protocase.phase3 import phase3
from protocase.event_insertion import (insert_events, deterministic_insert_events,
                                      align_event_args)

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

def _tamarin_check(content: str, mode: str = "parse",
                   timeout_override: int = None) -> dict:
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
        if maude_flag:
            maude_flag = f"--with-maude={maude_flag}"

        if mode == "parse":
            cmd = f'{tamarin_bin} {maude_flag} --parse-only "{wsl_path}"'
        else:
            cmd = f'{tamarin_bin} {maude_flag} --prove "{wsl_path}"'

        timeout = timeout_override or (120 if mode == "parse" else 300)
        full_cmd = f'export PATH=$PATH && {cmd}'

        result = subprocess.run(
            ["wsl", "-e", "bash", "-c", full_cmd],
            capture_output=True, text=True, timeout=timeout,
            encoding='utf-8', errors='replace'
        )
        output = result.stdout + result.stderr

        if mode == "parse":
            success = "Theory loaded" in output
            return {"success": success, "output": output, "mode": mode}
        else:
            loaded = "Theory loaded" in output
            lemmas = _parse_lemma_results(output)
            verified = sum(1 for l in lemmas.values() if l["result"] == "verified")
            falsified = sum(1 for l in lemmas.values() if l["result"] == "falsified")
            total = len(lemmas)
            success = loaded and total > 0 and falsified == 0
            return {
                "success": success, "output": output, "mode": mode,
                "lemmas": lemmas, "verified": verified,
                "falsified": falsified, "total": total,
            }

    except subprocess.TimeoutExpired:
        return {"success": False, "output": "TIMEOUT", "mode": mode,
                "lemmas": {}, "verified": 0, "falsified": 0, "total": 0}
    except Exception as e:
        return {"success": False, "output": str(e), "mode": mode,
                "lemmas": {}, "verified": 0, "falsified": 0, "total": 0}
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

def repair(spthy_path: str, protocol_name: str, model: str = "deepseek-chat",
           max_rounds: int = 3, case_base: dict = None,
           skip_phase1: bool = False, skip_phase2: bool = False,
           skip_phase3: bool = False, random_case: bool = False,
           run_prove: bool = False, prove_timeout: int = 300,
           fixed_lemmas: bool = False,
           enable_retain: bool = False,
           output_dir: str = None) -> dict:
    log = []

    def _log(msg):
        log.append(msg)
        print(f"  [{protocol_name}] {msg}")

    _parse_cache = {}
    _wf_cache = {}

    def _check_parse(c):
        key = hash(c)
        if key in _wf_cache:
            return _wf_cache[key][0]  # reuse WF cache's parse result
        if key not in _parse_cache:
            _parse_cache[key] = _tamarin_check(c, "parse")["success"]
        return _parse_cache[key]

    def _check_wf(c):
        key = hash(c)
        if key not in _wf_cache:
            result = _tamarin_check(c, "parse")
            parse_ok = result["success"]
            wf_ok = parse_ok and (
                "wellformedness checks failed" not in result["output"]
                and "not bound" not in result["output"]
            )
            if wf_ok:
                binding_issues = check_process_bindings(c)
                if binding_issues:
                    wf_ok = False
            _wf_cache[key] = (parse_ok, wf_ok)
            _parse_cache[key] = parse_ok  # share with _check_parse
        return _wf_cache[key]

    def _try_phase(description, current, transform_fn):
        if _check_parse(current):
            _log(f"{description}: already parses, skip")
            return current, True
        try:
            result = transform_fn(current)
        except Exception as e:
            _log(f"{description}: FAILED ({e}), keeping previous")
            return current, False
        new_ok = _check_parse(result)
        return result, new_ok

    with open(spthy_path, 'r', encoding='utf-8') as f:
        original = f.read()

    content = original

    err_vector = detect(original)
    active_errors = [k for k, v in err_vector.items() if v]
    _log(f"Detect: {', '.join(active_errors)}")

    if case_base is None:
        case_base = load_case_base()

    if random_case:
        import random
        candidates = [n for n in case_base if n != protocol_name]
        retrieved_name = random.choice(candidates) if candidates else None
        case_r_content = case_base[retrieved_name]["r_content"] if retrieved_name else ""
        score = 0.0
        _log(f"Random case: {retrieved_name}")
    else:
        retrieved_name, case_r_content, score = retrieve(
            err_vector, original, exclude_name=protocol_name, case_base=case_base
        )
        _log(f"Retrieve: {retrieved_name} (score={score:.3f})")
    case_meta = case_base.get(retrieved_name, {})

    own_case = case_base.get(protocol_name, {})
    own_r_content = own_case.get("r_content", "")
    verification_block = None
    event_sigs = None
    rule_context = None
    if fixed_lemmas and own_r_content:
        verification_block = extract_verification_block(own_r_content)
        event_sigs = extract_event_signatures(own_r_content)
        rule_context = extract_rule_context(own_r_content)
        _log(f"Fixed lemmas: {len(event_sigs)} event sigs, "
             f"{len(rule_context)} rule contexts from R-file")

    def _try_prove(c, label):
        if not run_prove:
            return c, None
        if not _check_parse(c):
            return c, None
        if not skip_phase3:
            c_with_lemma = phase3(c, case_meta, verification_block=verification_block)
            c_with_lemma = post_phase3_cleanup(c_with_lemma)
        else:
            c_with_lemma = c
        if not _check_parse(c_with_lemma):
            return c, None
        _log(f"{label}: prove running...")
        pr = _tamarin_check(c_with_lemma, "prove", timeout_override=prove_timeout)
        v, f, t = pr["verified"], pr["falsified"], pr["total"]
        timed_out = pr["output"] == "TIMEOUT"
        if timed_out:
            _log(f"{label}: TIMEOUT")
        else:
            _log(f"{label}: {v}/{t} verified, {f}/{t} falsified")
        return c_with_lemma, pr

    def _prove_ok(pr):
        if pr is None:
            return False
        return pr["output"] != "TIMEOUT" and pr["total"] > 0

    if skip_phase1:
        _log("Phase 1: SKIPPED")
    else:
        content, p1ok = _try_phase("Phase 1", content, phase1)
        _log(f"Phase 1 parse: {'OK' if p1ok else 'FAIL'}")

    missing_events = []
    if event_sigs and _check_parse(content):
        filtered_sigs = filter_event_signatures_for_sapic(event_sigs)
        r_event_counts = Counter()
        if own_r_content:
            for m in re.finditer(r'--\[([^\]]*)\]\s*->', own_r_content, re.DOTALL):
                action_block = m.group(1)
                for nm in re.finditer(r'(\w+)\s*\(', action_block):
                    r_event_counts[nm.group(1)] += 1
        p_event_counts = Counter()
        for m in re.finditer(r'\bevent\s+(\w+)\s*\(', content):
            p_event_counts[m.group(1)] += 1
        for s in filtered_sigs:
            name = s["name"]
            r_count = r_event_counts.get(name, 0)
            p_count = p_event_counts.get(name, 0)
            if p_count < r_count:
                missing_events.append(name)
        if missing_events:
            _log(f"Missing events: {', '.join(missing_events)}")

    prove_result = None
    if _check_parse(content) and not missing_events:
        content, prove_result = _try_prove(content, "After Phase 1")
        if _prove_ok(prove_result):
            _log("Phase 1 prove succeeded, skipping Phase 2")
            parse_ok = True
            wf_ok = True
            rounds = 0
            if enable_retain and case_base is not None:
                retain_case(case_base, protocol_name, content,
                            err_vector=err_vector)
                _log(f"Retain: added {protocol_name}_retained to case base "
                     f"(size={len(case_base)})")
            if output_dir:
                os.makedirs(output_dir, exist_ok=True)
                out_path = os.path.join(output_dir, f"{protocol_name}.spthy")
                with open(out_path, 'w', encoding='utf-8') as fout:
                    fout.write(content)
            ret = {
                "protocol": protocol_name, "parse_ok": parse_ok, "wf_ok": wf_ok,
                "content": content, "rounds": rounds,
                "retrieved_case": retrieved_name, "err_vector": err_vector, "log": log,
            }
            if prove_result:
                ret["prove"] = {
                    "success": prove_result["success"],
                    "verified": prove_result["verified"],
                    "falsified": prove_result["falsified"],
                    "total": prove_result["total"],
                    "lemmas": prove_result["lemmas"],
                    "timeout": prove_result["output"] == "TIMEOUT",
                }
            return ret

    if not skip_phase2:
        def _do_phase2(c):
            c2 = phase2(c, case_r_content, err_vector, model=model,
                        event_signatures=event_sigs)
            c2 = phase3_cleanup(c2)
            if event_sigs:
                filtered_sigs = filter_event_signatures_for_sapic(event_sigs)
                missing = sum(
                    1 for s in filtered_sigs
                    if not re.search(r'\bevent\s+' + re.escape(s["name"]) + r'\s*\(', c2)
                )
                if missing > 0:
                    _log(f"Event insertion: {missing} events missing")
                    c2 = insert_events(c2, filtered_sigs, model=model)
                    c2 = phase3_cleanup(c2)
            return c2

        def _safe_insert_events(base_content, filtered_sigs):
            _existing_events = set(
                m.group(1) for m in re.finditer(
                    r'\bevent\s+(\w+)\s*\(', base_content))

            try:
                c1 = insert_events(base_content, filtered_sigs, model=model)
                c1 = phase3_cleanup(c1, preserve_events=_existing_events)
                p_ok, w_ok = _check_wf(c1)
                if p_ok and w_ok:
                    _log("Event insertion attempt 1 (LLM batch): OK")
                    return c1
                _log("Event insertion attempt 1: failed (parse or WF)")
            except Exception as e:
                _log(f"Event insertion attempt 1: FAILED ({e})")

            c2 = deterministic_insert_events(base_content, filtered_sigs,
                                              rule_context=rule_context)
            if c2 != base_content:
                c2 = phase3_cleanup(c2, preserve_events=_existing_events)
                p_ok, w_ok = _check_wf(c2)
                if p_ok and w_ok:
                    _log("Event insertion attempt 2 (deterministic): OK")
                    return c2
                _log("Event insertion attempt 2: failed")

            _log("Event insertion attempt 3: one-at-a-time")
            current = base_content
            inserted = 0
            for sig in filtered_sigs:
                if re.search(r'\bevent\s+' + re.escape(sig["name"]) + r'\s*\(', current):
                    continue
                trial = deterministic_insert_events(current, [sig],
                                                     rule_context=rule_context)
                if trial != current:
                    trial = phase3_cleanup(trial, preserve_events=_existing_events)
                    p_ok, w_ok = _check_wf(trial)
                    if p_ok and w_ok:
                        current = trial
                        inserted += 1
                    else:
                        _log(f"  Skipping event {sig['name']} (WF fail)")
            if inserted > 0:
                _log(f"Event insertion attempt 3: inserted {inserted} event(s)")
            return current

        if not _check_parse(content):
            try:
                content_new = _do_phase2(content)
                if _check_parse(content_new):
                    _, wf_p2 = _check_wf(content_new)
                    if not wf_p2:
                        _log("Phase 2: parse OK but WF failed, running OP7")
                        content_new = op7_fix_unbound_event_vars(content_new)
                    content = content_new
                    p2ok = True
                else:
                    _log("Phase 2: output doesn't parse, keeping previous")
                    p2ok = False
            except Exception as e:
                _log(f"Phase 2: FAILED ({e})")
                p2ok = False
        elif missing_events:
            _log(f"Phase 2: safe insertion for {len(missing_events)} event(s)")
            filtered_sigs = filter_event_signatures_for_sapic(event_sigs)
            content_new = _safe_insert_events(content, filtered_sigs)
            if _check_parse(content_new):
                content = content_new
                p2ok = True
            else:
                _log("Phase 2: all insertion attempts failed, trying full rewrite")
                try:
                    content_new = _do_phase2(content)
                    if _check_parse(content_new):
                        content = content_new
                        p2ok = True
                    else:
                        _log("Phase 2: full rewrite also failed, keeping Phase 1")
                        p2ok = False
                except Exception as e:
                    _log(f"Phase 2: full rewrite FAILED ({e})")
                    p2ok = False
        else:
            _log("Phase 2: already parses, no missing events, skip")
            p2ok = True
        evt_count = len(re.findall(r'\bevent\s+\w+\s*\(', content))
        _log(f"Phase 2 parse: {'OK' if p2ok else 'FAIL'} ({evt_count} events)")

    content_before_4b = content
    _existing_4b = set(
        m.group(1) for m in re.finditer(r'\bevent\s+(\w+)\s*\(', content))
    content = phase3_cleanup(content, preserve_events=_existing_4b)
    if event_sigs and _check_parse(content):
        filtered_sigs = filter_event_signatures_for_sapic(event_sigs)
        content_det = deterministic_insert_events(content, filtered_sigs,
                                                   rule_context=rule_context)
        if content_det != content:
            p_ok, w_ok = _check_wf(content_det)
            if p_ok and w_ok:
                content = content_det
                content = phase3_cleanup(content, preserve_events=_existing_4b)
            elif p_ok and not w_ok:
                _log("Step 4b: WF failed after det insertion, running OP7")
                content_det = op7_fix_unbound_event_vars(content_det,
                                                          preserve_events=_existing_4b)
                p_ok2, w_ok2 = _check_wf(content_det)
                if p_ok2 and w_ok2:
                    content = content_det
                    content = phase3_cleanup(content, preserve_events=_existing_4b)
                else:
                    _log("Step 4b: WF still fails after OP7, reverting det insertion")
    if _check_parse(content_before_4b) and not _check_parse(content):
        _log("Step 4b: operators broke parse, reverting")
        content = content_before_4b

    if event_sigs and _check_parse(content):
        content_aligned = align_event_args(content, event_sigs)
        if content_aligned != content:
            if _check_parse(content_aligned):
                content = content_aligned
            else:
                _log("Step 4c: event arg alignment broke parse, reverting")

    if not skip_phase3:
        def _do_phase3(c):
            c2 = phase3(c, case_meta, verification_block=verification_block)
            return post_phase3_cleanup(c2)

        content, p3ok = _try_phase("Phase 3", content, _do_phase3)
        mode_str = "fixed R-file lemmas" if verification_block else "template injection"
        _log(f"Phase 3: {mode_str} done, parse={'OK' if p3ok else 'FAIL'}")

    parse_result = _tamarin_check(content, "parse")
    parse_ok = parse_result["success"]
    wf_ok = parse_ok and "wellformedness checks failed" not in parse_result["output"]
    _log(f"Final: PS={'OK' if parse_ok else 'FAIL'} WF={'OK' if wf_ok else 'FAIL'}")

    revise_base = content
    rounds = 1
    while not parse_ok and rounds < max_rounds and not skip_phase2:
        _log(f"Revise round {rounds + 1}: re-running Phase 2")

        err_vector_new = detect(content)

        try:
            content_new = phase2(revise_base, case_r_content, err_vector_new,
                                 model=model, event_signatures=event_sigs)
        except Exception as e:
            _log(f"Revise Phase 2 FAILED ({e})")
            break
        content_new = phase3_cleanup(content_new)

        if event_sigs:
            filtered_sigs = filter_event_signatures_for_sapic(event_sigs)
            try:
                content_new = insert_events(content_new, filtered_sigs, model=model)
                content_new = phase3_cleanup(content_new)
            except Exception:
                pass

        if not skip_phase3:
            content_new = phase3(content_new, case_meta,
                                 verification_block=verification_block)
            content_new = post_phase3_cleanup(content_new)

        parse_result = _tamarin_check(content_new, "parse")
        new_ok = parse_result["success"]

        if new_ok or not parse_ok:
            content = content_new
            parse_ok = new_ok
            wf_ok = parse_ok and "wellformedness checks failed" not in parse_result["output"]

        _log(f"Revise {rounds + 1}: PS={'OK' if parse_ok else 'FAIL'} WF={'OK' if wf_ok else 'FAIL'}")
        rounds += 1

    prove_result = None
    if run_prove and parse_ok:
        _log(f"Prove: running (timeout={prove_timeout}s)...")
        prove_result = _tamarin_check(content, "prove",
                                       timeout_override=prove_timeout)
        v = prove_result["verified"]
        f = prove_result["falsified"]
        t = prove_result["total"]
        timed_out = prove_result["output"] == "TIMEOUT"
        if timed_out:
            _log(f"Prove: TIMEOUT ({prove_timeout}s)")
        else:
            _log(f"Prove: {v}/{t} verified, {f}/{t} falsified")

    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
        out_path = os.path.join(output_dir, f"{protocol_name}.spthy")
        with open(out_path, 'w', encoding='utf-8') as f:
            f.write(content)

    if enable_retain and parse_ok and case_base is not None:
        retain_case(case_base, protocol_name, content,
                    err_vector=err_vector)
        _log(f"Retain: added {protocol_name}_retained to case base "
             f"(size={len(case_base)})")

    ret = {
        "protocol": protocol_name,
        "parse_ok": parse_ok,
        "wf_ok": wf_ok,
        "content": content,
        "rounds": rounds,
        "retrieved_case": retrieved_name,
        "err_vector": err_vector,
        "log": log,
    }
    if prove_result is not None:
        ret["prove"] = {
            "success": prove_result["success"],
            "verified": prove_result["verified"],
            "falsified": prove_result["falsified"],
            "total": prove_result["total"],
            "lemmas": prove_result["lemmas"],
            "timeout": prove_result["output"] == "TIMEOUT",
        }
    return ret

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print("Usage: python -m protocase.repair <spthy_file> <protocol_name> [--model MODEL] [--output-dir DIR]")
        sys.exit(1)

    spthy_path = sys.argv[1]
    protocol_name = sys.argv[2]

    model = "deepseek-chat"
    output_dir = None

    args = sys.argv[3:]
    for i, arg in enumerate(args):
        if arg == "--model" and i + 1 < len(args):
            model = args[i + 1]
        if arg == "--output-dir" and i + 1 < len(args):
            output_dir = args[i + 1]

    result = repair(spthy_path, protocol_name, model=model, output_dir=output_dir)
    print(f"\nResult: PS={'OK' if result['parse_ok'] else 'FAIL'} "
          f"WF={'OK' if result['wf_ok'] else 'FAIL'} "
          f"rounds={result['rounds']} retrieved={result['retrieved_case']}")
