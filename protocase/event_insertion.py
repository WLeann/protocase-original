# Process-aware event insertion for SAPIC+ models.

import re

from protocase.llm import call_llm, extract_spthy
from protocase.operators import _extract_balanced, _extract_vars_from_pattern

def parse_sapic_processes(content: str) -> list:
    processes = []

    for m in re.finditer(
        r'^let\s+(\w+)\s*\(([^)]*)\)\s*=(.*?)'
        r'(?=^let\s+\w+\s*\(|^process:|^rule\s|^lemma\s|^restriction\s|^end\b)',
        content, re.MULTILINE | re.DOTALL
    ):
        name = m.group(1)
        params_str = m.group(2)
        body = m.group(3)

        tilde_vars = set()
        params = []
        for p in params_str.split(','):
            p = p.strip()
            if not p:
                continue
            p_clean = re.sub(r'\s*:\s*\w+', '', p)
            if p_clean.startswith('~'):
                bare = p_clean[1:]
                tilde_vars.add(bare)
                params.append(bare)
            else:
                params.append(p_clean)

        new_vars = set()
        for nm_m in re.finditer(r'\bnew\s+(~?)(\w+)(?:\s*:\s*\w+)?\s*;', body):
            tilde, nm = nm_m.group(1), nm_m.group(2)
            new_vars.add(nm)
            if tilde:
                tilde_vars.add(nm)

        let_vars = set()
        for lm in re.finditer(r'\blet\s+', body):
            pos = lm.end()
            if pos < len(body) and body[pos] == '<':
                lhs = _extract_balanced(body, pos, '<', '>')
                let_vars.update(_extract_vars_from_pattern(lhs))
            else:
                sm = re.match(r'([a-zA-Z_]\w*)(?:\s*:\s*\w+)?\s*=', body[pos:])
                if sm:
                    let_vars.add(sm.group(1))

        in_vars = set()
        for im in re.finditer(r'\bin\s*\(', body):
            start = im.end() - 1
            inner = _extract_balanced(body, start, '(', ')')
            in_vars.update(_extract_vars_from_pattern(inner))

        bound_vars = set(params) | new_vars | let_vars | in_vars

        processes.append({
            "name": name,
            "params": params,
            "body": body.strip(),
            "bound_vars": bound_vars,
            "new_vars": new_vars,
            "let_vars": let_vars,
            "in_vars": in_vars,
            "tilde_vars": tilde_vars,
        })

    return processes

_ROLE_ALIASES = {
    'a': ['alice', 'initiator', 'client', 'sender'],
    'b': ['bob', 'responder', 'receiver', 'device'],
    's': ['server', 'serveur', 'tgs'],
    'i': ['initiator', 'alice', 'client'],
    'r': ['responder', 'bob'],
}

_RULE_ROLE_MAP = {
    'i_': 'initiator',
    'a_': 'initiator',
    'client_': 'initiator',
    'alice_': 'initiator',
    'r_': 'responder',
    'b_': 'responder',
    'bob_': 'responder',
    's_': 'server',
    'serv_': 'server',
    'server_': 'server',
}

_ROLE_TYPE_POSITION = {
    'initiator': 0,   # first process
    'responder': 1,   # second process
    'server': -1,     # last process (often third)
}

def _match_event_to_process(event_sig: dict, processes: list) -> str:
    proc_names = [p["name"] for p in processes]
    proc_lower = [n.lower() for n in proc_names]

    if not proc_names:
        return None

    event_name = event_sig["name"]
    rule_name = event_sig.get("rule_name", "")

    role_suffix = _extract_role_suffix(event_name)
    if role_suffix:
        target = _find_process_by_role(role_suffix, proc_names, proc_lower)
        if target:
            return target

    rule_lower = rule_name.lower()
    for prefix, role_type in _RULE_ROLE_MAP.items():
        if rule_lower.startswith(prefix):
            pos = _ROLE_TYPE_POSITION.get(role_type, 0)
            if abs(pos) < len(processes):
                return proc_names[pos]
            break

    for i, pn in enumerate(proc_lower):
        if pn in rule_lower:
            return proc_names[i]

    nl = event_name.lower()
    if 'running' in nl and len(processes) >= 1:
        return proc_names[0]
    if 'commit' in nl and len(processes) >= 2:
        return proc_names[1]
    if ('server' in nl or 'serveur' in nl or 'answer' in nl):
        for i, pn in enumerate(proc_lower):
            if 'server' in pn or 'serveur' in pn:
                return proc_names[i]
        return proc_names[-1] if len(processes) >= 3 else proc_names[0]
    if 'secret' in nl:
        return proc_names[0]
    if 'send' in nl and len(processes) >= 1:
        return proc_names[0]
    if 'recv' in nl and len(processes) >= 2:
        return proc_names[1]

    return proc_names[0]

def _extract_role_suffix(event_name: str) -> str:
    for prefix in ['running_', 'commit_', 'secret_', 'sesskey_',
                   'accept_', 'install_', 'clientkey_', 'serverkey_',
                   'Running_', 'Commit_', 'Secret_']:
        if event_name.startswith(prefix) or event_name.lower().startswith(prefix.lower()):
            suffix = event_name[len(prefix):]
            if suffix:
                return suffix

    m = re.match(r'(?:Running|Commit|Secret|Accept|Install)([A-Z]\w*)', event_name)
    if m:
        return m.group(1)

    return None

def _find_process_by_role(role: str, proc_names: list, proc_lower: list) -> str:
    rl = role.lower()

    for i, pn in enumerate(proc_lower):
        if pn == rl:
            return proc_names[i]

    for i, pn in enumerate(proc_lower):
        if pn.startswith(rl):
            return proc_names[i]

    aliases = _ROLE_ALIASES.get(rl, [])
    for alias in aliases:
        for i, pn in enumerate(proc_lower):
            if pn == alias or pn.startswith(alias):
                return proc_names[i]

    if '_' in role:
        parts = role.split('_')
        for part in parts:
            result = _find_process_by_role(part, proc_names, proc_lower)
            if result:
                return result

    return None

def _match_event_to_process_rfile(event_sig: dict, processes: list,
                                   rule_context: dict) -> str:
    rule_name = event_sig.get("rule_name", "")
    ctx = rule_context.get(rule_name) if rule_context else None

    if not ctx or not processes:
        return _match_event_to_process(event_sig, processes)

    proc_names = [p["name"] for p in processes]
    proc_lower = [n.lower() for n in proc_names]

    for fact in ctx["premise_facts"]:
        if fact.startswith("State") or fact.startswith("!State"):
            role_part = re.sub(r'^!?State', '', fact)
            role_part = re.sub(r'\d+$', '', role_part)  # StateA1 → A
            if role_part:
                target = _find_process_by_role(role_part, proc_names, proc_lower)
                if target:
                    return target

    if ctx["ltk_count"] >= 2:
        best = max(processes, key=lambda p: len(p["params"]))
        return best["name"]

    if ctx["identities"] == 1 and ctx["identity_vars"]:
        id_var = ctx["identity_vars"][0]
        target = _find_process_by_role(id_var, proc_names, proc_lower)
        if target:
            return target

    return _match_event_to_process(event_sig, processes)

def _find_best_process_for_event(event_sig: dict, processes: list,
                                  rule_context: dict = None) -> tuple:
    args = event_sig.get("args_pattern", "")
    clean_args = re.sub(r'\$(\w)', r'\1', args)
    clean_args = re.sub(r'~(\w)', r'\1', clean_args)

    _BUILTINS = {'senc', 'sdec', 'aenc', 'adec', 'sign', 'verify',
                 'h', 'pk', 'kdf', 'true', 'false', 'inc', 'dec',
                 'mac', 'hmac', 'fst', 'snd', 'exp', 'inv', 'mult',
                 'plus', 'XOR', 'xor', 'id'}
    all_tokens = set(re.findall(r'\b([a-zA-Z_]\w*)\b', clean_args))
    func_names = set(re.findall(r'(\w+)\s*\(', clean_args))
    arg_vars = {v for v in all_tokens if v not in _BUILTINS and v not in func_names}

    if not arg_vars:
        if rule_context:
            target = _match_event_to_process_rfile(event_sig, processes, rule_context)
        else:
            target = _match_event_to_process(event_sig, processes)
        return target, clean_args

    if rule_context:
        heuristic = _match_event_to_process_rfile(event_sig, processes, rule_context)
    else:
        heuristic = _match_event_to_process(event_sig, processes)

    valid_processes = []
    for proc in processes:
        bound_lower = {v.lower(): v for v in proc["bound_vars"]}
        unbound = set()
        rename_map = {}
        for av in arg_vars:
            if av in proc["bound_vars"]:
                continue  # exact match
            elif av.lower() in bound_lower:
                rename_map[av] = bound_lower[av.lower()]
            else:
                matched = False
                for prefix in ('id', 'pk'):
                    candidate = prefix + av
                    if candidate in proc["bound_vars"]:
                        rename_map[av] = candidate
                        matched = True
                        break
                    elif candidate.lower() in bound_lower:
                        rename_map[av] = bound_lower[candidate.lower()]
                        matched = True
                        break
                if not matched:
                    unbound.add(av)
        if not unbound:
            valid_processes.append((proc["name"], rename_map))

    if not valid_processes:
        return None, None

    for name, rmap in valid_processes:
        if name == heuristic:
            renamed = _apply_renames(clean_args, rmap)
            proc = next((p for p in processes if p["name"] == name), None)
            if proc:
                renamed = _restore_tildes(renamed, proc.get("tilde_vars", set()))
            return name, renamed

    name, rmap = valid_processes[0]
    renamed = _apply_renames(clean_args, rmap)
    proc = next((p for p in processes if p["name"] == name), None)
    if proc:
        renamed = _restore_tildes(renamed, proc.get("tilde_vars", set()))
    return name, renamed

def _apply_renames(args: str, rename_map: dict) -> str:
    for old_name, new_name in rename_map.items():
        args = re.sub(r'\b' + re.escape(old_name) + r'\b', new_name, args)
    return args

def _restore_tildes(args: str, tilde_vars: set) -> str:
    for var in tilde_vars:
        args = re.sub(r'(?<!~)\b' + re.escape(var) + r'\b', '~' + var, args)
    return args

def _placement_hint(name: str) -> str:
    nl = name.lower()
    if 'running' in nl:
        return "BEFORE the last `out()` in this process"
    if 'commit' in nl:
        return "AFTER the last verification/pattern-match step"
    if 'secret' in nl:
        return "AFTER the key/secret value becomes available"
    if 'sesskey' in nl:
        return "AFTER the session key is confirmed"
    if 'answer' in nl:
        return "AFTER processing the request"
    if 'send' in nl:
        return "BEFORE the `out()` statement"
    if 'recv' in nl:
        return "AFTER the `in()` and verification"
    if 'server' in nl or 'serveur' in nl:
        return "AFTER key generation/distribution"
    if 'accept' in nl:
        return "AFTER final verification"
    return "at the appropriate protocol step"

def _format_var_list(proc: dict) -> str:
    parts = []
    if proc["params"]:
        parts.append(f"Parameters: {', '.join(proc['params'])}")
    if proc["new_vars"]:
        parts.append(f"Fresh nonces (new): {', '.join(sorted(proc['new_vars']))}")
    if proc["let_vars"]:
        parts.append(f"Let-bound: {', '.join(sorted(proc['let_vars']))}")
    if proc["in_vars"]:
        parts.append(f"Received (in): {', '.join(sorted(proc['in_vars']))}")
    return '\n      '.join(parts)

_SYSTEM = """You are a Tamarin/SAPIC+ expert. Your ONLY task is inserting `event` statements into SAPIC+ process definitions.
Rules:
- Each event is `event Name(args);` with a SEMICOLON
- Every argument MUST be a variable that is in scope (listed in "Available variables")
- Do NOT change any existing code — ONLY add event statements
- Do NOT add lemmas, restrictions, or rules
- Output ONLY the complete .spthy file inside a ```spthy code block"""

_TEMPLATE = """Insert the required event statements into this SAPIC+ model.

## Model:
```spthy
{model}
```

## Event insertion plan:

{assignments}

## Variable mapping guide:
- Identity arguments (A, B, I, R, actor, peer) → map to identity parameters (idA, pkA, idB, pkB, etc.)
- If an identity parameter is NOT available (e.g., no idB), use the public name constant (e.g., 'B')
- Nonce arguments (na, nb, ni, nr, Na, Nb) → map to matching nonce variables (Na, Nb, etc.)
- Key arguments (kab, key, K, kas, kbs) → map to key variables (Kab, K, Kas, Kbs, etc.)
- Tuple arguments (<x, y>) → construct from available variables
- String constants ('init', 'resp', '1', 'A', 'B') → keep as-is

## IMPORTANT: Running/Commit convention
- `Running(<'X','Y',...>)` is emitted by role Y (NOT role X). It means "Y is running, expecting X to commit."
- `Commit(<'X','Y',...>)` is emitted by role X. It means "X commits to the agreement with Y."
- Example: `Running(<'R','T',...>)` goes in the Tag process, `Commit(<'R','T',...>)` goes in the Reader process.

## Example:
Before:
```
let Alice(idA, skA, pkB) =
  new Na;
  let msg = aenc(<idA, Na>, pkB) in
  out(msg);
  in(resp);
  let <Nb, =Na> = adec(resp, skA) in
  out(aenc(Nb, pkB));
  0
```
After (with `event Running(A, B, <na, nb>)` and `event Secret(A, B, nb)` inserted):
```
let Alice(idA, skA, pkB) =
  new Na;
  let msg = aenc(<idA, Na>, pkB) in
  out(msg);
  in(resp);
  let <Nb, =Na> = adec(resp, skA) in
  event Running(idA, pkB, <Na, Nb>);
  event Secret(idA, pkB, Nb);
  out(aenc(Nb, pkB));
  0
```

Output the COMPLETE model with ALL {total_count} events inserted inside a ```spthy code block.
**If you omit any event, the model is USELESS.**"""

def _build_assignments(missing_sigs: list, processes: list) -> str:
    groups = {}
    for sig in missing_sigs:
        target = _match_event_to_process(sig, processes)
        if target not in groups:
            groups[target] = []
        groups[target].append(sig)

    lines = []
    for proc in processes:
        pname = proc["name"]
        if pname not in groups:
            continue

        lines.append(f"### In process `{pname}({', '.join(proc['params'])}):`")
        lines.append(f"    Available variables:")
        lines.append(f"      {_format_var_list(proc)}")
        lines.append(f"    Events to insert:")

        for sig in groups[pname]:
            hint = _placement_hint(sig["name"])
            lines.append(
                f"    - `event {sig['name']}({sig['args_pattern']});`"
                f" — {hint}"
            )

        lines.append("")

    return "\n".join(lines)

def _extract_identity_constants(content: str) -> dict:
    constants = {}
    m = re.search(
        r'^process:\s*\n?(.*?)(?=^rule\s|^lemma\s|^restriction\s|^end\b)',
        content, re.MULTILINE | re.DOTALL
    )
    if not m:
        return constants
    proc_block = m.group(1)
    for lm in re.finditer(r"let\s+(\w+)\s*=\s*'(\w+)'\s+in\b", proc_block):
        var_name = lm.group(1)   # e.g., 'idB_'
        const_val = lm.group(2)  # e.g., 'B'
        constants[const_val] = var_name
    return constants

def _ensure_identity_params(content: str, missing_sigs: list,
                            processes: list) -> str:
    proc_events = {}
    for sig in missing_sigs:
        target = _match_event_to_process(sig, processes)
        proc_events.setdefault(target, []).append(sig)

    identity_map = _extract_identity_constants(content)
    if not identity_map:
        return content

    for proc in processes:
        if proc["name"] not in proc_events:
            continue

        needed_ids = set()
        for sig in proc_events[proc["name"]]:
            args = sig["args_pattern"]
            for part in re.split(r',(?![^<]*>)', args):
                part = part.strip()
                if re.match(r'^[A-Z]$', part):
                    needed_ids.add(part)

        for id_letter in sorted(needed_ids):
            has_it = False
            for v in proc["bound_vars"]:
                vl = v.lower()
                if (vl == f"id{id_letter.lower()}"
                        or vl == id_letter.lower()
                        or vl == f"pk{id_letter.lower()}"):
                    has_it = True
                    break
            if has_it:
                continue
            if id_letter not in identity_map:
                continue

            proc_var = identity_map[id_letter]   # e.g., 'idB_'
            param_name = f"id{id_letter}"         # e.g., 'idB'

            def_match = re.search(
                rf"let\s+{re.escape(proc['name'])}\s*\(([^)]*)\)\s*=",
                content
            )
            if def_match:
                old_params = def_match.group(1)
                new_params = f"{old_params}, {param_name}"
                content = content.replace(
                    f"let {proc['name']}({old_params}) =",
                    f"let {proc['name']}({new_params}) =",
                    1
                )

            proc_block_match = re.search(
                r'^process:.*?(?=^rule\s|^lemma\s|^restriction\s|^end\b)',
                content, re.MULTILINE | re.DOTALL
            )
            if proc_block_match:
                start = proc_block_match.start()
                end = proc_block_match.end()
                block = content[start:end]
                inv_pat = re.compile(
                    rf'(!?\s*{re.escape(proc["name"])}\s*\()([^)]*)\)'
                )
                block = inv_pat.sub(
                    lambda m: f"{m.group(1)}{m.group(2)}, {proc_var})",
                    block
                )
                content = content[:start] + block + content[end:]

            proc["params"].append(param_name)
            proc["bound_vars"].add(param_name)

    return content

def insert_events(content: str, event_signatures: list,
                  model: str = "deepseek-chat") -> str:
    if not event_signatures:
        return content

    missing = []
    for sig in event_signatures:
        if not re.search(r'\bevent\s+' + re.escape(sig["name"]) + r'\s*\(', content):
            missing.append(sig)

    if not missing:
        return content

    processes = parse_sapic_processes(content)
    if not processes:
        return content

    content = _ensure_identity_params(content, missing, processes)
    processes = parse_sapic_processes(content)

    assignments = _build_assignments(missing, processes)

    prompt = _TEMPLATE.format(
        model=content,
        assignments=assignments,
        total_count=len(missing),
    )

    response = call_llm(prompt, model=model, system=_SYSTEM,
                        temperature=0.1)
    result = extract_spthy(response)

    if 'theory' not in result or 'begin' not in result or 'end' not in result:
        return content

    still_missing = []
    for sig in missing:
        if not re.search(r'\bevent\s+' + re.escape(sig["name"]) + r'\s*\(', result):
            still_missing.append(sig)

    if not still_missing:
        return result  # All events inserted

    if len(still_missing) < len(missing):
        result = _insert_one_by_one(result, still_missing, processes, model)
        return result

    return _insert_one_by_one(content, missing, processes, model)

def _insert_one_by_one(content: str, missing_sigs: list,
                       processes: list, model: str) -> str:
    current = content

    for sig in missing_sigs:
        target = _match_event_to_process(sig, processes)
        target_proc = next((p for p in processes if p["name"] == target), None)
        if not target_proc:
            continue

        hint = _placement_hint(sig["name"])
        var_info = _format_var_list(target_proc)

        prompt = f"""Insert exactly ONE event into this SAPIC+ model.

## Model:
```spthy
{current}
```

## Insert this event in process `{target}`:
`event {sig["name"]}({sig["args_pattern"]});`

## Available variables in `{target}({', '.join(target_proc['params'])})`:
      {var_info}

## Placement: {hint}
## Map reference argument names to available variables (A→idA, B→idB, na→Na, etc.)
## Do NOT change any other code. Output the COMPLETE model inside a ```spthy code block."""

        response = call_llm(prompt, model=model, system=_SYSTEM,
                            temperature=0.0)
        result = extract_spthy(response)

        if ('theory' in result and 'begin' in result and 'end' in result
                and re.search(r'\bevent\s+' + re.escape(sig["name"]) + r'\s*\(', result)):
            current = result

    return current

def deterministic_insert_events(content: str, event_sigs: list,
                                rule_context: dict = None) -> str:
    if not event_sigs:
        return content

    _SKIP_PREFIXES = ('IN_', 'OUT_')
    _SKIP_NAMES = {
        'Reveal', 'Register', 'KeyGen', 'LtkReveal', 'RevLtk',
        'HonestA', 'HonestB', 'Honest', 'HonestAS', 'HonestClient',
        'HonestServer', 'Compromise',
    }
    filtered = []
    for sig in event_sigs:
        name = sig["name"]
        if any(name.startswith(p) for p in _SKIP_PREFIXES):
            continue
        if name in _SKIP_NAMES:
            continue
        filtered.append(sig)

    missing = []
    for sig in filtered:
        if not re.search(r'\bevent\s+' + re.escape(sig["name"]) + r'\s*\(', content):
            missing.append(sig)

    if not missing:
        return content

    processes = parse_sapic_processes(content)
    if not processes:
        return content

    count = 0
    for sig in missing:
        name = sig["name"]

        target_name, clean_args = _find_best_process_for_event(
            sig, processes, rule_context)
        if target_name is None:
            continue
        target = next((p for p in processes if p["name"] == target_name), None)
        if not target:
            continue

        insert_pos = _find_insert_pos_in_content(name, target_name, content,
                                                  event_args=clean_args)
        if insert_pos is None:
            continue

        line_start = content.rfind('\n', 0, insert_pos) + 1
        next_nl = content.find('\n', insert_pos)
        if next_nl == -1:
            next_nl = len(content)
        ref_line = content[line_start:next_nl]
        indent = re.match(r'(\s*)', ref_line).group(1) or '   '

        event_line = f"{indent}event {name}({clean_args});\n"
        content = content[:insert_pos] + event_line + content[insert_pos:]
        count += 1

        processes = parse_sapic_processes(content)

    if count > 0:
        print(f"    Deterministic insertion: added {count} event(s)")

    return content

def _find_insert_pos_in_content(event_name: str, proc_name: str,
                                content: str, event_args: str = None) -> int:
    proc_header = re.search(
        r'^let\s+' + re.escape(proc_name) + r'\s*\([^)]*\)\s*=',
        content, re.MULTILINE
    )
    if not proc_header:
        return None

    body_start = proc_header.end()
    body_end_m = re.search(
        r'^(?:let\s+\w+\s*\(|process:|rule\s|lemma\s|restriction\s|end\b)',
        content[body_start:], re.MULTILINE
    )
    body_end = body_start + body_end_m.start() if body_end_m else len(content)

    body_region = content[body_start:body_end]
    nl = event_name.lower()

    if 'running' in nl:
        m = re.search(r'^([ \t]*)out\s*\(', body_region, re.MULTILINE)
        if m:
            return body_start + m.start()
        m = re.search(r'^([ \t]*)event\s+', body_region, re.MULTILINE)
        if m:
            return body_start + m.start()
        return None

    if 'commit' in nl or 'session' in nl:
        last_end = 0
        for m in re.finditer(
            r'(?:in\s*\([^;]*\)\s*;|'
            r'let\s+<?[^=]+=\s*\S[^;]*\s+in\b)\s*\n',
            body_region
        ):
            last_end = m.end()
        if last_end > 0:
            return body_start + last_end
        m = re.search(r'^([ \t]*)out\s*\(', body_region, re.MULTILINE)
        if m:
            return body_start + m.start()
        return None

    if 'secret' in nl:
        last_let = 0
        for m in re.finditer(r'let\s+\w+\s*=[^;]+\s+in\b\s*\n', body_region):
            last_let = m.end()
        if last_let > 0:
            return body_start + last_let
        m = re.search(r'^([ \t]*)out\s*\(', body_region, re.MULTILINE)
        if m:
            return body_start + m.start()
        return None

    if event_args:
        arg_vars = set(re.findall(r'\b([A-Z]\w+)\b', event_args))
        arg_vars -= {'PRK', 'TH'}  # common prefixes, keep full names
        last_arg_bind = 0
        for av in arg_vars:
            for m in re.finditer(
                r'\blet\s+' + re.escape(av) + r'\s*(?::\w+)?\s*=.*?\s+in\b\s*\n',
                body_region
            ):
                last_arg_bind = max(last_arg_bind, m.end())
        if last_arg_bind > 0:
            rest = body_region[last_arg_bind:]
            m_out = re.search(r'^([ \t]*)out\s*\(', rest, re.MULTILINE)
            if m_out:
                return body_start + last_arg_bind + m_out.start()
            return body_start + last_arg_bind

    m = re.search(r'^([ \t]*)out\s*\(', body_region, re.MULTILINE)
    if m:
        return body_start + m.start()
    return None

def align_event_args(content: str, event_sigs: list) -> str:
    if not event_sigs:
        return content

    r_sigs = {}
    for sig in event_sigs:
        name = sig["name"]
        args = sig.get("args_pattern", "")
        args = re.sub(r'\$(\w)', r'\1', args)
        args = re.sub(r'~(\w)', r'\1', args)
        r_sigs[name] = args

    has_id_fn = bool(re.search(r'\bfunctions:.*\bid/\d+', content))

    count = 0

    for m in re.finditer(
        r'(\bevent\s+(\w+)\s*\()([^;]*?)(\)\s*;)',
        content
    ):
        event_name = m.group(2)
        p_args = m.group(3).strip()

        if event_name not in r_sigs:
            continue

        r_args = r_sigs[event_name]
        new_args = _fix_event_args(event_name, p_args, r_args, content, has_id_fn)

        if new_args is not None and new_args != p_args:
            old_full = m.group(0)
            new_full = f"{m.group(1)}{new_args}{m.group(4)}"
            content = content.replace(old_full, new_full, 1)
            count += 1

    if count > 0:
        print(f"    Event arg alignment: fixed {count} event(s)")

    return content

def _fix_event_args(event_name: str, p_args: str, r_args: str,
                    content: str, has_id_fn: bool) -> str:
    p_parts = _split_args(p_args)
    r_parts = _split_args(r_args)

    if len(p_parts) != len(r_parts):
        return None  # arity mismatch — can't fix safely

    changed = False
    new_parts = list(p_parts)

    for i, (pp, rp) in enumerate(zip(p_parts, r_parts)):
        pp = pp.strip()
        rp = rp.strip()

        if pp.startswith('<') and not rp.startswith('<'):
            inner = pp[1:].rstrip('>')
            inner_parts = _split_args(inner)
            if inner_parts:
                new_parts[i] = inner_parts[0].strip()
                changed = True
            continue

        r_is_simple = bool(re.match(r'^[a-zA-Z_]\w*$', rp))
        if r_is_simple:
            pk_match = re.match(r'^pk\((\w+)\)$', pp)
            if pk_match:
                inner_var = pk_match.group(1)
                if has_id_fn:
                    new_parts[i] = f"id({inner_var})"
                    changed = True
                continue

            if re.match(r'^(?:sk|ltk|lk)\w+$', pp):
                if has_id_fn:
                    new_parts[i] = f"id({pp})"
                    changed = True
                else:
                    new_parts[i] = f"pk({pp})"
                    changed = True
                continue

    if not changed:
        return None

    return ', '.join(new_parts)

def _split_args(s: str) -> list:
    parts = []
    current = []
    depth = 0
    for ch in s:
        if ch == '<':
            depth += 1
        elif ch == '>':
            depth -= 1
        elif ch == ',' and depth == 0:
            parts.append(''.join(current))
            current = []
            continue
        current.append(ch)
    if current:
        parts.append(''.join(current))
    return parts
