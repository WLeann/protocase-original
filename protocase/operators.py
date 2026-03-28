# Deterministic repair operators for SAPIC+ protocol models.

import re

def op1_id_replace(content: str) -> str:
    proc_block = _extract_process_block(content)
    if not proc_block:
        return _remove_id_from_functions(content)

    id_bindings = {}
    for m in re.finditer(r'\blet\s+(\w+)\s*=\s*id\s*\(([^)]*)\)', proc_block):
        varname = m.group(1)
        const = _derive_string_constant(varname)
        if const:
            id_bindings[varname] = const

    if id_bindings:
        new_proc = proc_block
        for varname, const in id_bindings.items():
            new_proc = re.sub(
                r'(\blet\s+' + re.escape(varname) + r'\s*=\s*)id\s*\([^)]*\)',
                r'\g<1>' + const,
                new_proc
            )
        content = content.replace(proc_block, new_proc)

    remaining_id_calls = re.findall(r'\bid\s*\([^)]*\)', content)
    if remaining_id_calls:
        return content

    content = _remove_id_from_functions(content)
    return content

def _derive_string_constant(varname: str) -> str:
    if varname.startswith('id') and len(varname) > 2:
        suffix = varname[2:]
        return "'" + suffix[0].upper() + suffix[1:] + "'"
    return None

def _remove_id_from_functions(content: str) -> str:
    def _clean_functions(m):
        parts = [p.strip() for p in m.group(1).split(',')]
        parts = [p for p in parts if not re.match(r'^id/\d+$', p)]
        if not parts:
            return ''
        return 'functions: ' + ', '.join(parts)
    return re.sub(r'^functions:\s*(.+)$', _clean_functions, content, flags=re.MULTILINE)

def op1b_fix_literal_identity(content: str) -> str:
    if not re.search(r'\bfunctions:.*\bid/\d+', content):
        return content

    proc_block = _extract_process_block(content)
    if not proc_block:
        return content

    new_vars = re.findall(r'\bnew\s+~?(\w+)\s*[;:]', proc_block)
    if not new_vars:
        return content

    KEY_PREFIXES = ('sk', 'lk', 'ltk', 'K')

    def _strip_key_prefix(varname):
        for prefix in KEY_PREFIXES:
            if varname.startswith(prefix) and len(varname) > len(prefix):
                return varname[len(prefix):]
        return varname

    literal_to_newvar = {}
    for nv in new_vars:
        suffix = _strip_key_prefix(nv)
        if suffix:
            literal_to_newvar[suffix] = nv

    count = 0
    new_proc = proc_block
    for m in re.finditer(
        r"(\blet\s+\w+\s*=\s*)'([^']+)'(\s+in\b)", proc_block
    ):
        literal = m.group(2)
        if literal in literal_to_newvar:
            new_var = literal_to_newvar[literal]
            old_text = m.group(0)
            new_text = f"{m.group(1)}id({new_var}){m.group(3)}"
            new_proc = new_proc.replace(old_text, new_text, 1)
            count += 1

    if count > 0:
        content = content.replace(proc_block, new_proc)
        print(f"    OP1b: replaced {count} literal identity binding(s) with id() calls")

    return content

def op2_fix_binding(content: str) -> str:
    proc_block = _extract_process_block(content)
    if not proc_block:
        return content

    proc_defs = {}
    for m in re.finditer(r'^\s*let\s+(\w+)\s*\(([^)]+)\)\s*=', content, re.MULTILINE):
        name = m.group(1)
        params = [p.strip() for p in m.group(2).split(',')]
        proc_defs[name] = params

    all_params = set()
    for params in proc_defs.values():
        all_params.update(params)

    let_bindings = []
    for m in re.finditer(r'\blet\s+(\w+)\s*=\s*([^;]+?)\s+in\b', proc_block):
        varname = m.group(1)
        expr = m.group(2).strip()
        let_bindings.append((varname, expr))

    rename_map = {}
    for varname, expr in let_bindings:
        if varname in all_params:
            for proc_name, params in proc_defs.items():
                if varname not in params:
                    continue
                if re.search(r'!?\s*' + re.escape(proc_name) + r'\s*\(', proc_block):
                    rename_map[varname] = varname + '_'
                    break

    if not rename_map:
        return content

    new_proc = proc_block
    for old_name, new_name in rename_map.items():
        new_proc = re.sub(r'\b' + re.escape(old_name) + r'\b', new_name, new_proc)

    content = content.replace(proc_block, new_proc)
    return content

_BUILTIN_RULES = [
    ('symmetric-encryption', [r'\bsenc\b', r'\bsdec\b', r"\bsenc\{"]),
    ('dest-symmetric-encryption', [r'\bsenc\b', r'\bsdec\b', r"\bsenc\{"]),
    ('asymmetric-encryption', [r'\baenc\b', r'\badec\b', r"\baenc\{", r'\bpk\s*\(']),
    ('dest-asymmetric-encryption', [r'\baenc\b', r'\badec\b', r"\baenc\{", r'\bpk\s*\(']),
    ('signing', [r'\bsign\b', r'\bverify\b']),
    ('dest-signing', [r'\bsign\b', r'\bverify\b']),
    ('hashing', [r'\bh\s*\(', r'\bhash\s*\(']),
    ('diffie-hellman', [r"'g'\s*\^", r"\^"]),
    ('dest-pairing', [r'\bfst\b', r'\bsnd\b', r'<']),
    ('xor', [r'\bXOR\b', r'\bxor\b']),
]

def op3_trim_builtins(content: str) -> str:
    m = re.search(r'^builtins:\s*(.+)$', content, re.MULTILINE)
    if not m:
        return content

    current = [b.strip() for b in m.group(1).split(',')]
    if len(current) <= 2:
        return content

    body = content
    body = re.sub(r'^builtins:.*$', '', body, flags=re.MULTILINE)
    body = re.sub(r'^functions:.*$', '', body, flags=re.MULTILINE)
    body = re.sub(r'//.*$', '', body, flags=re.MULTILINE)

    needed = set()
    for builtin_name, patterns in _BUILTIN_RULES:
        for pat in patterns:
            if re.search(pat, body):
                needed.add(builtin_name)
                break

    trimmed = [b for b in current if b in needed]

    if not trimmed:
        trimmed = ['symmetric-encryption']

    new_line = 'builtins: ' + ', '.join(trimmed)
    content = re.sub(r'^builtins:\s*.+$', new_line, content, flags=re.MULTILINE)
    return content

def op4_cleanup(content: str) -> str:
    content = _remove_function_entry(content, 'placeholder/0')

    builtins_m = re.search(r'^builtins:\s*(.+)$', content, re.MULTILINE)
    if builtins_m and 'hashing' in builtins_m.group(1):
        content = _remove_function_entry(content, 'hash/1')
        lines = content.split('\n')
        new_lines = []
        for line in lines:
            if not line.strip().startswith('//'):
                line = re.sub(r'\bhash\s*\(', 'h(', line)
            new_lines.append(line)
        content = '\n'.join(new_lines)

    content = re.sub(r'^[ \t]*//\s*Cannot construct\b.*$\n?', '', content, flags=re.MULTILINE)

    content = re.sub(r'^[ \t]*//\s*let\b.*$\n?', '', content, flags=re.MULTILINE)

    content = re.sub(r'\n{3,}', '\n\n', content)

    content = re.sub(r'^functions:\s*$\n?', '', content, flags=re.MULTILINE)

    return content

def _remove_function_entry(content: str, entry: str) -> str:
    def _clean(m):
        parts = [p.strip() for p in m.group(1).split(',')]
        parts = [p for p in parts if p != entry]
        if not parts:
            return ''
        return 'functions: ' + ', '.join(parts)
    return re.sub(r'^functions:\s*(.+)$', _clean, content, flags=re.MULTILINE)

def _extract_process_block(content: str) -> str:
    m = re.search(r'^(process:\s*\n.*?)(?=^end\b)', content, re.MULTILINE | re.DOTALL)
    return m.group(1) if m else ""

def op5_fix_misplaced_reveal(content: str) -> str:
    reveal_patterns = [
        r'event\s+LtkReveal\s*\([^)]*\)\s*;?\s*\n?',
        r'event\s+Reveal\s*\([^)]*\)\s*;?\s*\n?',
        r'event\s+RevLtk\s*\([^)]*\)\s*;?\s*\n?',
    ]

    _ADVERSARY_NAMES = {'compromise', 'compromiseltk', 'revealltk', 'reveal'}
    proc_defs = list(re.finditer(
        r'^let\s+(\w+)\s*\([^)]*\)\s*=.*?(?=^let\s+\w+\s*\(|^process:)',
        content, re.MULTILINE | re.DOTALL))
    proc_block = _extract_process_block(content)

    regions = []
    for m in proc_defs:
        proc_name = m.group(1)
        if proc_name.lower() in _ADVERSARY_NAMES:
            continue  # don't strip Reveal from adversary processes
        regions.append((m.start(), m.end(), m.group(0)))
    if proc_block:
        start = content.find(proc_block)
        if start >= 0:
            regions.append((start, start + len(proc_block), proc_block))

    regions.sort(key=lambda r: r[0], reverse=True)

    for start, end, text in regions:
        cleaned = text
        for pat in reveal_patterns:
            cleaned = re.sub(pat, '', cleaned)
        if cleaned != text:
            content = content[:start] + cleaned + content[end:]

    return content

def op6_fix_tilde_on_params(content: str) -> str:
    # ~ prefix is only valid for new-bound vars, not process parameters
    for m in re.finditer(
        r'^(let\s+(\w+)\s*\(([^)]+)\)\s*=)(.*?)(?=^let\s+\w+\s*\(|^process:)',
        content, re.MULTILINE | re.DOTALL
    ):
        header = m.group(1)
        proc_name = m.group(2)
        params_str = m.group(3)
        body = m.group(4)

        params = {p.strip() for p in params_str.split(',')}

        new_vars = set(re.findall(r'\bnew\s+~?(\w+)(?:\s*:\s*\w+)?\s*;', body))

        fix_vars = params - new_vars
        if not fix_vars:
            continue

        new_body = body
        for var in fix_vars:
            new_body = re.sub(r'~' + re.escape(var) + r'\b', var, new_body)

        if new_body != body:
            old_full = header + body
            new_full = header + new_body
            content = content.replace(old_full, new_full)

    proc_block = _extract_process_block(content)
    if proc_block:
        new_vars = set(re.findall(r'\bnew\s+~?(\w+)(?:\s*:\s*\w+)?\s*;', proc_block))
        for m_tilde in re.finditer(r'~(\w+)', proc_block):
            var = m_tilde.group(1)
            if var not in new_vars:
                proc_block_fixed = proc_block.replace('~' + var, var)
                content = content.replace(proc_block, proc_block_fixed)
                proc_block = proc_block_fixed

    return content

def op7_fix_unbound_event_vars(content: str, preserve_events: set = None) -> str:
    removed_events = []
    if preserve_events is None:
        preserve_events = set()

    proc_defs = list(re.finditer(
        r'^(let\s+(\w+)\s*\(([^)]*)\)\s*=)(.*?)(?=^let\s+\w+\s*\(|^process:|^rule\s|^lemma\s|^restriction\s|^end\b)',
        content, re.MULTILINE | re.DOTALL))

    if not proc_defs:
        return content

    for proc_match in reversed(proc_defs):  # reverse to preserve positions
        proc_name = proc_match.group(2)
        params_str = proc_match.group(3)
        body = proc_match.group(4)

        new_body = body
        for evt_match in reversed(list(re.finditer(
                r'[ \t]*event\s+(\w+)\s*\(((?:[^()]*|\([^()]*\))*)\)\s*;[ \t]*\n?', body))):
            evt_name = evt_match.group(1)
            if evt_name in preserve_events:
                continue  # don't strip events from the original model
            evt_args = evt_match.group(2)
            used_vars = _extract_event_arg_vars(evt_args)
            body_before = body[:evt_match.start()]
            bound_vars = _collect_bound_vars(params_str, body_before)
            unbound = used_vars - bound_vars

            if unbound:
                removed_events.append((proc_name, evt_name, unbound))
                new_body = (new_body[:evt_match.start()]
                            + new_body[evt_match.end():])

        if new_body != body:
            old_full = proc_match.group(1) + body
            new_full = proc_match.group(1) + new_body
            content = content.replace(old_full, new_full, 1)

    if removed_events:
        for proc, evt, unb in removed_events:
            print(f"    OP7: removed event {evt} from {proc} (unbound: {unb})")

    return content

def check_process_bindings(content: str) -> list:
    issues = []
    proc_defs = list(re.finditer(
        r'^(let\s+(\w+)\s*\(([^)]*)\)\s*=)(.*?)(?=^let\s+\w+\s*\(|^process:|^rule\s|^lemma\s|^restriction\s|^end\b)',
        content, re.MULTILINE | re.DOTALL))
    for proc_match in proc_defs:
        proc_name = proc_match.group(2)
        params_str = proc_match.group(3)
        body = proc_match.group(4)
        for evt_match in re.finditer(
                r'event\s+(\w+)\s*\(((?:[^()]*|\([^()]*\))*)\)\s*;', body):
            evt_name = evt_match.group(1)
            evt_args = evt_match.group(2)
            used_vars = _extract_event_arg_vars(evt_args)
            body_before = body[:evt_match.start()]
            bound_vars = _collect_bound_vars(params_str, body_before)
            unbound = used_vars - bound_vars
            if unbound:
                issues.append((proc_name, evt_name, unbound))
    return issues

def _extract_balanced(text: str, start: int, open_ch: str, close_ch: str) -> str:
    if start >= len(text) or text[start] != open_ch:
        return ""
    depth = 0
    i = start
    while i < len(text):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
        i += 1
    return text[start + 1:]

def _extract_vars_from_pattern(pattern: str) -> set:
    clean = re.sub(r"'[^']*'", '', pattern)
    names = set()
    for m in re.finditer(r'=?~?([a-zA-Z_]\w*)', clean):
        name = m.group(1)
        pos = m.end()
        rest = clean[pos:].lstrip()
        if rest.startswith('('):
            continue  # function call
        if name in ('senc', 'sdec', 'aenc', 'adec', 'sign', 'verify',
                     'h', 'pk', 'kdf', 'true', 'false', 'let', 'in',
                     'new', 'event', 'if', 'then', 'else', 'out',
                     'Fr', 'In', 'Out', 'XOR', 'xor', 'fst', 'snd',
                     'mac', 'hmac', 'exp', 'inv', 'mult', 'plus'):
            continue
        names.add(name)
    return names

def _collect_bound_vars(params_str: str, body: str) -> set:
    bound = set()

    for p in params_str.split(','):
        p = p.strip().lstrip('~')
        p = re.sub(r'\s*:\s*\w+$', '', p)  # strip type annotation
        if p:
            bound.add(p)

    for m in re.finditer(r'\bnew\s+~?(\w+)(?:\s*:\s*\w+)?\s*;', body):
        bound.add(m.group(1))

    for m in re.finditer(r'\blet\s+', body):
        pos = m.end()
        if pos < len(body) and body[pos] == '<':
            lhs = _extract_balanced(body, pos, '<', '>')
            bound.update(_extract_vars_from_pattern(lhs))
        else:
            sm = re.match(r'([a-zA-Z_]\w*)(?:\s*:\s*\w+)?\s*=', body[pos:])
            if sm:
                bound.add(sm.group(1))

    for m in re.finditer(r'\bin\s*\(', body):
        start = m.end() - 1  # position of the '('
        inner = _extract_balanced(body, start, '(', ')')
        bound.update(_extract_vars_from_pattern(inner))

    return bound

def _extract_event_arg_vars(args_str: str) -> set:
    clean = re.sub(r"'[^']*'", '', args_str)

    used = set()
    for m in re.finditer(r'\b([a-zA-Z_]\w*)\b', clean):
        name = m.group(1)
        pos = m.end()
        rest = clean[pos:].lstrip()
        if rest.startswith('('):
            continue
        if name in ('senc', 'sdec', 'aenc', 'adec', 'sign', 'verify',
                     'h', 'pk', 'kdf', 'true', 'false', 'let', 'in',
                     'new', 'event', 'if', 'then', 'else', 'out',
                     'Fr', 'In', 'Out', 'XOR', 'xor', 'fst', 'snd',
                     'mac', 'hmac', 'exp', 'inv', 'mult', 'plus'):
            continue
        used.add(name)
    return used

def op10b_remove_dead_rules(content: str) -> str:
    rule_pattern = re.compile(
        r'^(rule\s+(\w+)(?:\s*\[[^\]]*\])?\s*:.*?->\s*\[[^\]]*\])',
        re.MULTILINE | re.DOTALL
    )
    rules = list(rule_pattern.finditer(content))
    if not rules:
        return content

    produced_facts = set()
    for rule_match in rules:
        rule_text = rule_match.group(1)
        concl_match = re.search(r'->\s*\[(.*)\]\s*$', rule_text, re.DOTALL)
        if concl_match:
            concl = concl_match.group(1)
            for fm in re.finditer(r'!(\w+)\s*\(', concl):
                produced_facts.add(fm.group(1))

    rules_to_remove = []
    for rule_match in rules:
        rule_text = rule_match.group(1)
        rule_name = rule_match.group(2)

        prem_match = re.search(r'\[\s*(.*?)\s*\]\s*--', rule_text, re.DOTALL)
        if not prem_match:
            continue
        prem = prem_match.group(1)

        prem_pfacts = set()
        for fm in re.finditer(r'!(\w+)\s*\(', prem):
            prem_pfacts.add(fm.group(1))

        if not prem_pfacts:
            continue

        dead_facts = prem_pfacts - produced_facts
        if dead_facts == prem_pfacts:
            rules_to_remove.append((rule_match, rule_name, dead_facts))

    if not rules_to_remove:
        return content

    for rule_match, rule_name, dead_facts in reversed(rules_to_remove):
        print(f"    OP10b: removing dead rule '{rule_name}' "
              f"(references unproduced: {', '.join(sorted(dead_facts))})")
        content = content[:rule_match.start()] + content[rule_match.end():]

    content = re.sub(r'\n{3,}', '\n\n', content)
    return content

def op13_fix_lemma_spacing(content: str) -> str:
    # Tamarin --parse-only accepts 'tb#i' but --prove fails on it
    def _fix_formula(m):
        formula = m.group(1)
        fixed = re.sub(r'(\w)(#\w)', r'\1 \2', formula)
        if fixed != formula:
            print(f"    OP13: fixed spacing in lemma formula")
        return '"' + fixed + '"'

    new_content = re.sub(
        r'"([^"]*)"',
        _fix_formula,
        content,
    )
    return new_content

_BUILTIN_TYPOS = {
    'symetric-encryption': 'symmetric-encryption',
    'symmertic-encryption': 'symmetric-encryption',
    'symmeric-encryption': 'symmetric-encryption',
    'symmetric-encyrption': 'symmetric-encryption',
    'diffie-helman': 'diffie-hellman',
    'diffie-helmann': 'diffie-hellman',
    'deffie-hellman': 'diffie-hellman',
    'assymetric-encryption': 'asymmetric-encryption',
    'asymetric-encryption': 'asymmetric-encryption',
    'asymmeric-encryption': 'asymmetric-encryption',
    'dest-symetric-encryption': 'dest-symmetric-encryption',
    'dest-assymetric-encryption': 'dest-asymmetric-encryption',
}

def op14_fix_builtin_typos(content: str) -> str:
    m = re.search(r'^builtins\s*:\s*(.+)$', content, re.MULTILINE)
    if not m:
        return content
    orig_line = m.group(0)
    fixed_line = orig_line
    for typo, correct in _BUILTIN_TYPOS.items():
        if typo in fixed_line:
            fixed_line = fixed_line.replace(typo, correct)
            print(f"    OP14: fixed builtin typo '{typo}' → '{correct}'")
    if fixed_line != orig_line:
        content = content.replace(orig_line, fixed_line, 1)
    return content

def op15_fix_missing_in(content: str) -> str:
    lines = content.split('\n')
    new_lines = []
    in_process = False
    count = 0

    for i, line in enumerate(lines):
        stripped = line.strip()

        if re.match(r'^let\s+\w+\s*\(', stripped):
            in_process = True
        if stripped.startswith('process:'):
            in_process = False  # below process block, different syntax

        if in_process and re.match(r'^let\s+\w+\s*=\s*.+', stripped):
            code_part = re.sub(r'//.*$', '', stripped).rstrip()
            if not code_part.endswith(' in') and not code_part.endswith(')in'):
                open_p = code_part.count('(') - code_part.count(')')
                open_a = code_part.count('<') - code_part.count('>')
                if open_p <= 0 and open_a <= 0:
                    for j in range(i + 1, min(i + 5, len(lines))):
                        next_s = lines[j].strip()
                        if not next_s or next_s.startswith('//'):
                            continue
                        if re.match(
                            r'^(let\s+\w+\s*\(|process:|restriction\s|lemma\s|rule\s|end\b)',
                            next_s,
                        ):
                            break
                        if re.match(r'^(let |event |out\(|in\(|if |0$|new )', next_s):
                            indent = len(line) - len(line.lstrip())
                            line = line.rstrip() + ' in'
                            count += 1
                        break

        new_lines.append(line)

    if count > 0:
        print(f"    OP15: added missing 'in' keyword to {count} let-binding(s)")
    return '\n'.join(new_lines)

def op16_fix_paren_balance_decl(content: str) -> str:
    def _fix_func_line(m):
        full = m.group(0)
        prefix = m.group(1)
        body = m.group(2)
        depth = 0
        result = []
        fixed = False
        for ch in body:
            if ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
            elif ch == ':' and depth > 0:
                result.append(')' * depth)
                fixed = True
                depth = 0
            result.append(ch)
        if depth > 0:
            result.append(')' * depth)
            fixed = True
        if fixed:
            print(f"    OP16: fixed unbalanced parentheses in functions: line")
        return prefix + ': ' + ''.join(result)

    content = re.sub(
        r'^(functions)\s*:\s*(.+)$',
        _fix_func_line,
        content,
        flags=re.MULTILINE
    )
    return content

def op17_fix_missing_let(content: str) -> str:
    lines = content.split('\n')
    new_lines = []
    in_process = False
    in_lemma = False
    count = 0

    for line in lines:
        stripped = line.strip()

        if re.match(r'^let\s+\w+\s*\(', stripped):
            in_process = True
        if stripped.startswith('process:'):
            in_process = False
        if re.match(r'^lemma\s+', stripped):
            in_lemma = True
        if in_lemma and stripped == '':
            in_lemma = False

        if in_process and not in_lemma and stripped:
            indent = len(line) - len(line.lstrip())

            if (stripped.startswith('<') and
                not stripped.startswith('let ') and
                '=' in stripped):
                depth = 0
                found_eq = False
                for ci, ch in enumerate(stripped):
                    if ch == '<':
                        depth += 1
                    elif ch == '>':
                        depth -= 1
                        if depth == 0:
                            rest = stripped[ci+1:].lstrip()
                            if rest.startswith('='):
                                found_eq = True
                            break
                if found_eq:
                    line = ' ' * indent + 'let ' + stripped
                    count += 1

            elif (re.match(r'\w+=', stripped) and
                  not re.match(r'(let |if |event |out\(|in\(|new |0$)', stripped) and
                  (' in' in stripped or stripped.endswith(' in'))):
                line = ' ' * indent + 'let ' + stripped
                count += 1

        new_lines.append(line)

    if count > 0:
        print(f"    OP17: added missing 'let' to {count} statement(s)")
    return '\n'.join(new_lines)

def op11_move_event_before_out(content: str) -> str:
    pattern = re.compile(
        r'([ \t]*)(out\s*\([^;]*\)\s*;)'        # group 2: out statement
        r'(\s*\n)'                                 # group 3: whitespace between
        r'([ \t]*)(event\s+\w+\s*\([^;]*\)\s*;)', # group 5: event statement
        re.DOTALL
    )

    count = 0
    while True:
        m = pattern.search(content)
        if not m:
            break
        indent_out = m.group(1)
        out_stmt = m.group(2)
        sep = m.group(3)
        indent_evt = m.group(4)
        evt_stmt = m.group(5)

        replacement = f"{indent_evt}{evt_stmt}{sep}{indent_out}{out_stmt}"
        content = content[:m.start()] + replacement + content[m.end():]
        count += 1
        if count > 20:
            break  # safety limit

    if count > 0:
        print(f"    OP11: moved {count} event(s) before out() statement(s)")
    return content

def op12_relocate_early_events(content: str, only_types: list = None) -> str:
    proc_defs = list(re.finditer(
        r'^let\s+(\w+)\s*\(([^)]*)\)\s*=(.*?)'
        r'(?=^let\s+\w+\s*\(|^process:|^rule\s|^lemma\s|^restriction\s|^end\b)',
        content, re.MULTILINE | re.DOTALL))

    if not proc_defs:
        return content

    count = 0
    for proc_m in reversed(proc_defs):  # reverse to keep offsets valid
        body = proc_m.group(3)
        params_str = proc_m.group(2)
        params = set(p.strip().lstrip('~').split(':')[0] for p in params_str.split(',') if p.strip())

        lines = body.split('\n')

        bound = set(params)
        bound_after = []  # bound_after[i] = vars bound after line i
        for line in lines:
            s = line.strip()
            # new x; or new ~x;
            for m in re.finditer(r'\bnew\s+~?(\w+)\s*[;:]', s):
                bound.add(m.group(1))
            # let <pattern> = expr in  (destructuring — pattern is between < and >)
            destr = re.match(r'let\s+<(.+)>\s*=', s)
            if destr:
                for v in re.finditer(r'=?~?([a-zA-Z_]\w*)', destr.group(1)):
                    bound.add(v.group(1))
            # let x = ... in  (simple binding)
            elif re.match(r'let\s+(\w+)\s*=', s):
                m = re.match(r'let\s+(\w+)\s*=', s)
                bound.add(m.group(1))
            # in(=x, y, ...);
            if re.match(r'\s*in\s*\(', s):
                for v in re.finditer(r'=?~?([a-zA-Z_]\w*)', s):
                    vname = v.group(1)
                    if vname == 'in':
                        continue
                    bound.add(vname)
            bound_after.append(set(bound))

        relocations = []
        for i, line in enumerate(lines):
            s = line.strip()
            evt_m = re.match(r'event\s+(\w+)\s*\((.+)\)\s*;?', s)
            if not evt_m:
                continue
            evt_name = evt_m.group(1)
            enl = evt_name.lower()
            supported = ['commit', 'running', 'derived']
            types_to_check = only_types if only_types else supported
            if not any(t in enl for t in types_to_check):
                continue
            if evt_name.startswith('IN_') or evt_name.startswith('OUT_'):
                continue

            # What variables does the event reference?
            evt_args_str = evt_m.group(2)
            evt_vars = set(re.findall(r'\b([a-zA-Z_]\w*)\b', evt_args_str))
            # Filter out function names (word followed by '(' in args)
            func_names = set(re.findall(r'\b(\w+)\s*\(', evt_args_str))
            evt_vars -= func_names
            # Filter out string constants (within quotes)
            evt_vars -= set(re.findall(r"'(\w+)'", evt_args_str))

            earliest = None
            for j in range(len(lines)):
                if evt_vars <= bound_after[j]:
                    earliest = j
                    break
            if earliest is None:
                continue

            if earliest + 1 >= i:
                continue
            first_io = None
            for k in range(earliest + 1, i):
                if re.match(r'\s*(in|out)\s*\(', lines[k]):
                    first_io = k
                    break
            if first_io is not None:
                relocations.append((i, first_io))

        if relocations:
            for old_i, new_i in sorted(relocations, reverse=True):
                line = lines.pop(old_i)
                stripped = line.rstrip()
                if stripped.endswith(')') and not stripped.endswith(';'):
                    line = stripped + ';\n'
                if old_i > 0 and old_i - 1 < len(lines):
                    prev = lines[old_i - 1].rstrip()
                    tail = [l.strip() for l in lines[old_i:] if l.strip()]
                    if not tail and prev.endswith(';'):
                        lines[old_i - 1] = prev[:-1] + '\n'
                lines.insert(new_i, line)
                count += 1
            new_body = '\n'.join(lines)
            content = content[:proc_m.start(3)] + new_body + content[proc_m.end(3):]

    if count > 0:
        print(f"    OP12: relocated {count} event(s) to earliest valid position")

    return content

def op13_relocate_late_commits(content: str) -> str:
    proc_defs = list(re.finditer(
        r'^(let\s+(\w+)\s*\(([^)]*)\)\s*=)(.*?)'
        r'(?=^let\s+\w+\s*\(|^process:|^rule\s|^lemma\s|^restriction\s|^end\b)',
        content, re.MULTILINE | re.DOTALL))

    if not proc_defs:
        return content

    count = 0
    for proc_m in reversed(proc_defs):
        body = proc_m.group(4)

        last_verify_end = -1
        for m in re.finditer(
            r'(?:'
            r'in\s*\([^;]*\)\s*;'
            r'|let\s+[^=]+=\s*(?:sdec|adec|snd|fst)\s*\([^;]*\s+in\b'
            r'|let\s+<?[^=]+=\s*\S[^;]*\s+in\b'
            r'|if\s+verify\s*\([^;]*=\s*true\s+then'
            r')',
            body
        ):
            last_verify_end = m.end()

        if last_verify_end <= 0:
            continue

        events_to_move = []
        for evt_m in re.finditer(
                r'([ \t]*event\s+(Commit\w*|Session\w*)\s*\([^;]*\);\s*\n)',
                body):
            if evt_m.start() < last_verify_end:
                after_evt = body[evt_m.end():]
                if re.search(r'\bin\s*\(', after_evt):
                    events_to_move.append(evt_m)

        if not events_to_move:
            continue

        new_body = body
        collected = []
        for evt_m in reversed(events_to_move):
            collected.insert(0, evt_m.group(0))
            new_body = new_body[:evt_m.start()] + new_body[evt_m.end():]

        new_last_verify = -1
        for m in re.finditer(
            r'(?:'
            r'in\s*\([^;]*\)\s*;'
            r'|let\s+[^=]+=\s*(?:sdec|adec|snd|fst)\s*\([^;]*\s+in\b'
            r'|let\s+<?[^=]+=\s*\S[^;]*\s+in\b'
            r'|if\s+verify\s*\([^;]*=\s*true\s+then'
            r')',
            new_body
        ):
            new_last_verify = m.end()

        if new_last_verify > 0:
            nl_pos = new_body.find('\n', new_last_verify)
            if nl_pos == -1:
                nl_pos = len(new_body)
            insert_pos = nl_pos + 1
            insertion = ''.join(collected)
            new_body = new_body[:insert_pos] + insertion + new_body[insert_pos:]
            count += len(events_to_move)

        old_full = proc_m.group(1) + body
        new_full = proc_m.group(1) + new_body
        content = content.replace(old_full, new_full, 1)

    if count > 0:
        print(f"    OP13: relocated {count} Commit/Session event(s) after verification")

    return content

def op14_add_missing_compromise(content: str) -> str:
    proc_block_m = re.search(r'^process:', content, re.MULTILINE)
    if not proc_block_m:
        return content

    block_text = content[proc_block_m.start():]

    called = set()
    for m in re.finditer(r'\b(Compromise\w*)\s*\(', block_text):
        called.add(m.group(1))

    defined = set(re.findall(r'^let\s+(\w+)\s*\(', content, re.MULTILINE))

    missing = called - defined
    if not missing:
        return content

    for proc_name in sorted(missing):
        uses_pk = bool(re.search(r'\bout\s*\(\s*pk\s*\(', content))
        uses_id = bool(re.search(r'\bout\s*\(\s*id\s*\(', content))

        formula_text = ''
        for lm in re.finditer(r'(?:lemma|restriction)\s+\w+.*?"(.*?)"',
                              content, re.DOTALL):
            formula_text += ' ' + lm.group(1)

        if 'RevLtk(' in formula_text:
            event_name = 'RevLtk'
        elif 'Reveal(' in formula_text:
            event_name = 'Reveal'
        elif re.search(r'Compromise\s*\(', formula_text):
            event_name = 'Compromise'
        else:
            # Default based on process name
            event_name = 'Reveal'

        if uses_pk and not uses_id:
            id_wrapper = 'pk(s)'
        elif uses_id:
            id_wrapper = 'id(s)'
        else:
            id_wrapper = 's'

        proc_def = (f"\nlet {proc_name}(s) =\n"
                    f"  event {event_name}({id_wrapper}); out(s)\n\n")

        content = content[:proc_block_m.start()] + proc_def + content[proc_block_m.start():]

        proc_block_m = re.search(r'^process:', content, re.MULTILINE)

        print(f"    OP14: added missing {proc_name} process "
              f"(event={event_name}, id={id_wrapper})")

    return content

def op15_fix_in_let_shadow(content: str) -> str:
    proc_defs = list(re.finditer(
        r'^(let\s+(\w+)\s*\([^)]*\)\s*=)(.*?)'
        r'(?=^let\s+\w+\s*\(|^process:|^rule\s|^lemma\s|^restriction\s|^end\b)',
        content, re.MULTILINE | re.DOTALL))

    if not proc_defs:
        return content

    count = 0
    for proc_m in reversed(proc_defs):
        body = proc_m.group(3)

        shadow_pat = re.compile(
            r'\bin\s*\((?:<[^>]*,\s*)?(\w+)(?:\s*,[^)]*)?'   # in(... VAR ...) or in(VAR)
            r'\)\s*;'
            r'(.*?)'                                           # intervening lines
            r'\blet\s+\1\s*=\s*(sdec|adec)\s*\(\s*\1\s*,',   # let VAR = sdec(VAR,
            re.DOTALL
        )

        m = shadow_pat.search(body)
        if not m:
            continue

        var_name = m.group(1)
        if var_name in ('senc', 'sdec', 'aenc', 'adec', 'h', 'pk', 'true', 'false'):
            continue

        new_var = var_name + '_enc'

        new_body = body

        in_m = re.search(
            r'(\bin\s*\([^)]*?)\b' + re.escape(var_name) + r'\b([^)]*\)\s*;)',
            new_body
        )
        if in_m:
            orig = in_m.group(0)
            fixed = (in_m.group(1) + new_var + in_m.group(2))
            new_body = new_body.replace(orig, fixed, 1)

        new_body = re.sub(
            r'(\b(?:sdec|adec)\s*\(\s*)' + re.escape(var_name) + r'(\s*,)',
            r'\g<1>' + new_var + r'\2',
            new_body,
            count=1
        )

        new_body = re.sub(
            r'(\bevent\s+IN_\w+\s*\(\s*)' + re.escape(var_name) + r'\b',
            r'\g<1>' + new_var,
            new_body
        )

        if new_body != body:
            old_full = proc_m.group(1) + body
            new_full = proc_m.group(1) + new_body
            content = content.replace(old_full, new_full, 1)
            count += 1

    if count > 0:
        print(f"    OP15: fixed {count} variable shadowing pattern(s)")

    return content

def op_fix_bare_pk_in_process(content: str) -> str:
    proc_m = re.search(r'^process:', content, re.MULTILINE)
    if not proc_m:
        return content
    before = content[:proc_m.start()]
    proc_block = content[proc_m.start():]

    sk_vars = {}
    for m in re.finditer(r'\bnew\s+~?(sk\w+)', proc_block):
        sk_name = m.group(1)          # e.g. "skA"
        suffix = sk_name[2:]          # e.g. "A"
        sk_vars[suffix] = sk_name

    if not sk_vars:
        return content

    new_block = proc_block
    count = 0
    for suffix, sk_name in sk_vars.items():
        pk_bare = 'pk' + suffix       # e.g. "pkA"
        pattern = r'\b' + re.escape(pk_bare) + r'\b'
        if re.search(pattern, new_block):
            replacement = f'pk({sk_name})'
            new_block = re.sub(pattern, replacement, new_block)
            count += 1

    if count > 0:
        print(f"    OP_pkfix: fixed {count} bare pk reference(s) in process block")
        content = before + new_block

    return content

def phase3_cleanup(content: str, preserve_events: set = None) -> str:
    content = op1b_fix_literal_identity(content)
    content = op5_fix_misplaced_reveal(content)
    content = op6_fix_tilde_on_params(content)
    content = op7_fix_unbound_event_vars(content, preserve_events=preserve_events)
    content = op10b_remove_dead_rules(content)
    content = op11_move_event_before_out(content)
    content = op12_relocate_early_events(content)
    content = op13_relocate_late_commits(content)
    content = op14_add_missing_compromise(content)
    content = op15_fix_in_let_shadow(content)
    content = op_fix_bare_pk_in_process(content)
    return content

def op_align_event_names(content: str) -> str:
    lemma_events = set()
    for lm in re.finditer(r'lemma\s+\w+.*?"(.*?)"', content, re.DOTALL):
        for ev in re.finditer(r'([A-Z]\w*)\s*\(', lm.group(1)):
            name = ev.group(1)
            if name not in ('Ex', 'All'):
                lemma_events.add(name)

    model_events = set()
    for m in re.finditer(r'\bevent\s+(\w+)\s*\(', content):
        model_events.add(m.group(1))

    missing = lemma_events - model_events
    if not missing:
        return content

    proc_defs = list(re.finditer(
        r'^let\s+(\w+)\s*\(([^)]*)\)\s*=(.*?)'
        r'(?=^let\s+\w+\s*\(|^process:|^rule\s|^lemma\s|^restriction\s|^end\b)',
        content, re.MULTILINE | re.DOTALL))

    count = 0
    for miss in sorted(missing):
        matched = None
        for mev in model_events:
            if miss.startswith(mev) and len(miss) > len(mev):
                suffix = miss[len(mev):]
                if 1 <= len(suffix) <= 3 and suffix[0].isupper():
                    matched = (mev, suffix)
                    break
        if not matched:
            continue

        old_name, role_suffix = matched

        target_proc = None
        for pm in proc_defs:
            pname = pm.group(1)
            if pname.lower() == role_suffix.lower() or \
               pname.lower().startswith(role_suffix.lower()):
                target_proc = pm
                break
        if not target_proc:
            continue

        proc_body = target_proc.group(3)
        params = [p.strip().lstrip('~') for p in target_proc.group(2).split(',')]

        evt_pat = re.compile(
            r'(\bevent\s+)' + re.escape(old_name) + r'(\s*\()([^)]+)(\))')
        evt_m = evt_pat.search(proc_body)
        if not evt_m:
            continue

        args_str = evt_m.group(3)

        rl = role_suffix.lower()
        top_args = _split_top_args(args_str)
        params_lower = {p.lower(): p for p in params}

        for idx, arg in enumerate(top_args):
            arg_s = arg.strip()
            m_lit = re.match(r"^'([A-Za-z])'$", arg_s)
            if not m_lit:
                continue
            lit_char = m_lit.group(1).lower()
            for pk in params_lower:
                if pk.endswith(lit_char) and len(pk) > 1:
                    top_args[idx] = params_lower[pk]
                    break

        self_arg = None
        peer_arg = None
        for idx, arg in enumerate(top_args):
            a = arg.strip().lstrip('~')
            al = a.lower()
            if al not in params_lower:
                continue
            if al.endswith(rl):
                self_arg = idx
            else:
                if peer_arg is None:
                    peer_arg = idx

        new_args_str = args_str
        if self_arg is not None and peer_arg is not None and peer_arg < self_arg:
            top_args[self_arg], top_args[peer_arg] = top_args[peer_arg], top_args[self_arg]
        new_args_str = ', '.join(top_args)

        new_event = evt_m.group(1) + miss + evt_m.group(2) + new_args_str + evt_m.group(4)
        new_body = proc_body[:evt_m.start()] + new_event + proc_body[evt_m.end():]
        content = content[:target_proc.start(3)] + new_body + content[target_proc.end(3):]
        count += 1
        model_events.discard(old_name)
        model_events.add(miss)

        proc_defs = list(re.finditer(
            r'^let\s+(\w+)\s*\(([^)]*)\)\s*=(.*?)'
            r'(?=^let\s+\w+\s*\(|^process:|^rule\s|^lemma\s|^restriction\s|^end\b)',
            content, re.MULTILINE | re.DOTALL))

    if count > 0:
        print(f"    OP_align: renamed {count} event(s) to match lemma references")

    return content

def _split_top_args(s: str) -> list:
    parts = []
    depth = 0
    current = []
    for ch in s:
        if ch == '<':
            depth += 1
            current.append(ch)
        elif ch == '>':
            depth -= 1
            current.append(ch)
        elif ch == ',' and depth == 0:
            parts.append(''.join(current).strip())
            current = []
        else:
            current.append(ch)
    if current:
        parts.append(''.join(current).strip())
    return parts

def post_phase3_cleanup(content: str) -> str:
    content = op10b_remove_dead_rules(content)
    content = op13_fix_lemma_spacing(content)
    content = op_align_event_names(content)
    return content

def phase1(content: str) -> str:
    content = op14_fix_builtin_typos(content)
    content = op16_fix_paren_balance_decl(content)
    content = op15_fix_missing_in(content)
    content = op17_fix_missing_let(content)
    content = op1_id_replace(content)
    content = op2_fix_binding(content)
    content = op3_trim_builtins(content)
    content = op4_cleanup(content)
    return content

if __name__ == "__main__":
    import sys
    import os

    if len(sys.argv) < 2:
        print("Usage: python operators.py <file_or_dir> [--write-dir OUTDIR]")
        sys.exit(1)

    target = sys.argv[1]
    write_dir = None
    if '--write-dir' in sys.argv:
        idx = sys.argv.index('--write-dir')
        write_dir = sys.argv[idx + 1]
        os.makedirs(write_dir, exist_ok=True)

    files = []
    if os.path.isdir(target):
        files = sorted(
            os.path.join(target, f)
            for f in os.listdir(target)
            if f.endswith('.spthy')
        )
    else:
        files = [target]

    for f in files:
        name = os.path.basename(f)
        with open(f, 'r', encoding='utf-8') as fh:
            original = fh.read()

        fixed = phase1(original)
        changed = fixed != original

        if write_dir:
            out_path = os.path.join(write_dir, name)
            with open(out_path, 'w', encoding='utf-8') as fh:
                fh.write(fixed)

        status = "CHANGED" if changed else "unchanged"
        print(f"  {name:<28} {status}")
