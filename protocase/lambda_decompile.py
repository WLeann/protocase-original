# Decompile SAPIC+ models to lambda calculus representation.

import re
from collections import OrderedDict

class Op:
    __slots__ = ('kind', 'args')

    def __init__(self, kind: str, *args):
        self.kind = kind
        self.args = args

    def __repr__(self):
        return f"{self.kind}({', '.join(str(a) for a in self.args)})"

    def __eq__(self, other):
        return isinstance(other, Op) and self.kind == other.kind and self.args == other.args

    def __hash__(self):
        return hash((self.kind, self.args))

def _normalize_expr(expr: str) -> str:
    expr = expr.strip()
    result = _parse_expr(expr)
    return result

def _parse_expr(s: str) -> str:
    s = s.strip()
    if not s:
        return s

    if s.startswith('<') and s.endswith('>'):
        inner = s[1:-1]
        parts = _split_top_level(inner, ',')
        normalized = [_parse_expr(p) for p in parts]
        return f"tuple({', '.join(normalized)})"

    m = re.match(r'^(\w+)\s*\((.+)\)$', s, re.DOTALL)
    if m:
        fname = m.group(1)
        args_str = m.group(2)
        parts = _split_top_level(args_str, ',')
        normalized = [_parse_expr(p) for p in parts]
        return f"{fname}({', '.join(normalized)})"

    if s.startswith('='):
        return f"={_parse_expr(s[1:])}"

    if s.startswith("'") and s.endswith("'"):
        return s

    return s.strip()

def _split_top_level(s: str, sep: str) -> list:
    parts = []
    depth_p = 0
    depth_a = 0
    current = []

    for ch in s:
        if ch == '(':
            depth_p += 1
        elif ch == ')':
            depth_p -= 1
        elif ch == '<':
            depth_a += 1
        elif ch == '>':
            depth_a -= 1
        elif ch == sep and depth_p == 0 and depth_a == 0:
            parts.append(''.join(current).strip())
            current = []
            continue
        current.append(ch)

    if current:
        parts.append(''.join(current).strip())
    return parts

def _parse_body(body: str, role: str) -> list:
    ops = []
    body = re.sub(r'//[^\n]*', '', body)

    pos = 0
    text = body

    while pos < len(text):
        rest = text[pos:].lstrip()
        if not rest or rest == '0':
            break

        m = re.match(r'new\s+(\w+)\s*;', rest)
        if m:
            ops.append(Op('Gen', m.group(1)))
            pos += (len(text) - len(rest)) - pos + m.end()
            continue

        m = re.match(r'out\s*\(', rest)
        if m:
            expr, end = _extract_balanced(rest, m.start() + 3)
            tail = rest[end:].lstrip()
            if tail.startswith(';'):
                end += len(rest[end:]) - len(tail) + 1
            ops.append(Op('Send', _normalize_expr(expr)))
            pos += (len(text) - len(rest)) - pos + end
            continue

        m = re.match(r'in\s*\(', rest)
        if m:
            expr, end = _extract_balanced(rest, m.start() + 2)
            tail = rest[end:].lstrip()
            if tail.startswith(';'):
                end += len(rest[end:]) - len(tail) + 1
            ops.append(Op('Recv', _normalize_expr(expr)))
            pos += (len(text) - len(rest)) - pos + end
            continue

        m = re.match(r'event\s+(\w+)\s*\(', rest)
        if m:
            ev_name = m.group(1)
            ev_args, ev_end = _extract_balanced(rest, m.start() + len(m.group(0)) - 1)
            tail = rest[ev_end:].lstrip()
            if tail.startswith(';'):
                ev_end += len(rest[ev_end:]) - len(tail) + 1
            ops.append(Op('Event', ev_name, _normalize_expr(ev_args)))
            pos += (len(text) - len(rest)) - pos + ev_end
            continue

        m = re.match(r'let\s+', rest)
        if m:
            after_let = rest[m.end():]
            eq_pos = _find_top_level_eq(after_let)
            if eq_pos is not None:
                pattern = after_let[:eq_pos].strip()
                after_eq = after_let[eq_pos + 1:]
                in_pos = _find_top_level_in(after_eq)
                if in_pos is not None:
                    expr = after_eq[:in_pos - 2].strip()  # -2 to exclude 'in'
                else:
                    sm = re.search(r';', after_eq)
                    if sm:
                        expr = after_eq[:sm.start()].strip()
                        in_pos = sm.start() + 1
                    else:
                        expr = after_eq.strip()
                        in_pos = len(after_eq)

                norm_pattern = _normalize_expr(pattern)
                norm_expr = _normalize_expr(expr)

                if re.match(r'^\w+$', pattern):
                    ops.append(Op('Assign', pattern, norm_expr))
                else:
                    ops.append(Op('Check', norm_pattern, norm_expr))

                pos += (len(text) - len(rest)) - pos + m.end() + eq_pos + 1 + in_pos
                continue

        m = re.match(r'if\s+', rest)
        if m:
            then_pos = _find_top_level_keyword(rest, 'then')
            if then_pos is not None:
                cond = rest[m.end():then_pos].strip()
                ops.append(Op('Check', _normalize_expr(cond), 'true'))
                pos += (len(text) - len(rest)) - pos + then_pos + 4
            else:
                pos += (len(text) - len(rest)) - pos + len(rest)
            continue

        pos += (len(text) - len(rest)) - pos + 1

    return ops

def _extract_balanced(text: str, start: int) -> tuple:
    paren_start = text.index('(', start)
    depth = 0
    for i in range(paren_start, len(text)):
        if text[i] == '(':
            depth += 1
        elif text[i] == ')':
            depth -= 1
            if depth == 0:
                return text[paren_start + 1:i], i + 1
    return text[paren_start + 1:], len(text)

def _find_top_level_eq(s: str) -> int:
    depth_p = 0
    depth_a = 0
    for i, ch in enumerate(s):
        if ch == '(':
            depth_p += 1
        elif ch == ')':
            depth_p -= 1
        elif ch == '<':
            depth_a += 1
        elif ch == '>':
            depth_a -= 1
        elif ch == '=' and depth_p == 0 and depth_a == 0:
            if i > 0 and s[i-1] == '=':
                continue
            if i + 1 < len(s) and s[i+1] == '=':
                continue
            if i + 1 < len(s) and s[i+1].isalnum():
                if i == 0 or s[i-1] in ' \t\n,<':
                    continue
            return i
    return None

def _find_top_level_keyword(s: str, keyword: str) -> int:
    klen = len(keyword)
    depth_p = 0
    depth_a = 0
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == '(':
            depth_p += 1
        elif ch == ')':
            depth_p -= 1
        elif ch == '<':
            depth_a += 1
        elif ch == '>':
            depth_a -= 1
        elif depth_p == 0 and depth_a == 0:
            if s[i:i+klen] == keyword:
                if (i == 0 or not s[i-1].isalnum()) and \
                   (i + klen >= len(s) or not s[i+klen].isalnum()):
                    return i
        i += 1
    return None

def _find_top_level_in(s: str) -> int:
    depth_p = 0
    depth_a = 0
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == '(':
            depth_p += 1
        elif ch == ')':
            depth_p -= 1
        elif ch == '<':
            depth_a += 1
        elif ch == '>':
            depth_a -= 1
        elif depth_p == 0 and depth_a == 0:
            if s[i:i+2] == 'in' and (i == 0 or not s[i-1].isalnum()):
                if i + 2 >= len(s) or not s[i+2].isalnum():
                    return i + 2
        i += 1
    return None

def decompile(sapic_content: str) -> OrderedDict:
    roles = OrderedDict()

    proc_pattern = re.compile(r'^let\s+(\w+)\s*\(([^)]*)\)\s*=', re.MULTILINE)
    matches = list(proc_pattern.finditer(sapic_content))

    infra = {'CompromiseLtk', 'CompromiseStk', 'Compromise', 'RevealLtk'}

    for i, m in enumerate(matches):
        name = m.group(1)
        if name in infra:
            continue

        params_str = m.group(2).strip()
        params = [p.strip() for p in params_str.split(',') if p.strip()] if params_str else []

        start = m.end()
        if i + 1 < len(matches):
            end = matches[i + 1].start()
        else:
            rest = sapic_content[start:]
            end_m = re.search(r'^(process:|restriction\s|lemma\s|rule\s)', rest, re.MULTILINE)
            end = start + end_m.start() if end_m else len(sapic_content)

        body = sapic_content[start:end]
        ops = _parse_body(body, name)

        roles[name] = {
            "knows": params,
            "ops": ops,
        }

    return roles

def _alpha_rename_ops(knows: list, ops: list) -> tuple:
    var_map = {}
    counter = [0]

    def rename(name: str) -> str:
        if name.startswith("'") and name.endswith("'"):
            return name  # string constant
        if name.startswith('='):
            return '=' + rename(name[1:])
        if name in var_map:
            return var_map[name]
        new_name = f"v{counter[0]}"
        var_map[name] = new_name
        counter[0] += 1
        return new_name

    def rename_expr(expr: str) -> str:
        if not expr:
            return expr

        if expr.startswith("'") and expr.endswith("'"):
            return expr

        if expr.startswith('='):
            return '=' + rename_expr(expr[1:])

        m = re.match(r'^(\w+)\((.+)\)$', expr, re.DOTALL)
        if m:
            fname = m.group(1)
            args_str = m.group(2)
            if fname in ('tuple', 'senc', 'sdec', 'aenc', 'adec', 'h', 'hash',
                         'sign', 'verify', 'pk', 'sk', 'mac', 'kdf', 'hkdf',
                         'encap', 'decap', 'exp', 'mod', 'xor', 'fst', 'snd',
                         'concat', 'hmac', 'HKDF', 'KDF'):
                parts = _split_top_level(args_str, ',')
                renamed = [rename_expr(p.strip()) for p in parts]
                return f"{fname}({', '.join(renamed)})"
            else:
                parts = _split_top_level(args_str, ',')
                renamed = [rename_expr(p.strip()) for p in parts]
                return f"{fname}({', '.join(renamed)})"

        if re.match(r'^\w+$', expr):
            return rename(expr)

        return expr

    renamed_knows = [rename(p) for p in knows]

    renamed_ops = []
    for op in ops:
        if op.kind == 'Gen':
            renamed_ops.append(Op('Gen', rename(op.args[0])))
        elif op.kind == 'Send':
            renamed_ops.append(Op('Send', rename_expr(op.args[0])))
        elif op.kind == 'Recv':
            renamed_ops.append(Op('Recv', rename_expr(op.args[0])))
        elif op.kind == 'Assign':
            renamed_ops.append(Op('Assign', rename(op.args[0]), rename_expr(op.args[1])))
        elif op.kind == 'Check':
            renamed_ops.append(Op('Check', rename_expr(op.args[0]), rename_expr(op.args[1])))
        elif op.kind == 'Event':
            renamed_ops.append(Op('Event', op.args[0], rename_expr(op.args[1])))
        elif op.kind == 'Branch':
            renamed_ops.append(op)  # skip complex branches
        else:
            renamed_ops.append(op)

    return renamed_knows, renamed_ops

def lambda_equiv(lambda1: OrderedDict, lambda2: OrderedDict,
                 include_events: bool = False) -> dict:
    roles1 = set(lambda1.keys())
    roles2 = set(lambda2.keys())

    role_map = _match_roles(lambda1, lambda2)

    per_role = {}
    all_match = True

    for r1, r2 in role_map.items():
        if r2 is None:
            per_role[r1] = {"match": False, "details": f"Role {r1} has no match in repaired"}
            all_match = False
            continue

        data1 = lambda1[r1]
        data2 = lambda2[r2]

        knows1, ops1 = _alpha_rename_ops(data1["knows"], data1["ops"])
        knows2, ops2 = _alpha_rename_ops(data2["knows"], data2["ops"])

        if not include_events:
            ops1 = [o for o in ops1 if o.kind != 'Event']
            ops2 = [o for o in ops2 if o.kind != 'Event']

        knows_match = knows1 == knows2
        ops_match, diff_details = _compare_ops(ops1, ops2)

        match = knows_match and ops_match
        if not match:
            all_match = False

        details_parts = []
        if not knows_match:
            details_parts.append(f"Knows mismatch: GT={knows1} vs Rep={knows2}")
        if not ops_match:
            details_parts.append(diff_details)

        per_role[r1] = {
            "match": match,
            "gt_role": r1,
            "rep_role": r2,
            "knows_match": knows_match,
            "ops_match": ops_match,
            "gt_ops": len(ops1),
            "rep_ops": len(ops2),
            "details": "; ".join(details_parts) if details_parts else "OK",
        }

    matched_r2 = {v for v in role_map.values() if v is not None}
    for r2 in roles2 - matched_r2:
        if r2 in {'CompromiseLtk', 'CompromiseStk', 'Compromise', 'RevealLtk'}:
            continue
        per_role[f"EXTRA:{r2}"] = {
            "match": False,
            "details": f"Extra role {r2} in repaired, not in GT",
        }
        all_match = False

    lines = []
    for role, info in per_role.items():
        status = "OK" if info["match"] else "MISMATCH"
        lines.append(f"  {role}: {status} — {info['details']}")

    return {
        "equivalent": all_match,
        "per_role": per_role,
        "summary": "\n".join(lines),
    }

def _match_roles(l1: OrderedDict, l2: OrderedDict) -> dict:
    ALIASES = {
        'A': {'Alice', 'Initiator', 'Client', 'Prover', 'Device'},
        'B': {'Bob', 'Responder', 'Server', 'Verifier'},
        'S': {'Server', 'KGC', 'TTP'},
        'P': {'Alice', 'Client', 'Prover', 'Initiator'},
        'Q': {'Bob', 'Server', 'Responder', 'Verifier'},
        'I': {'Initiator', 'Alice', 'Client'},
        'R': {'Responder', 'Bob', 'Server'},
        'C': {'Client', 'Alice'},
        'Alice': {'A', 'Initiator', 'Client'},
        'Bob': {'B', 'Responder', 'Server'},
        'Server': {'S', 'TTP', 'KGC'},
        'Client': {'C', 'P', 'Alice'},
    }

    role_map = {}
    r2_names = set(l2.keys())
    used = set()

    for r1 in l1.keys():
        if r1 in r2_names and r1 not in used:
            role_map[r1] = r1
            used.add(r1)
            continue

        matched = False
        for r2 in r2_names - used:
            if r1.lower() == r2.lower():
                role_map[r1] = r2
                used.add(r2)
                matched = True
                break
        if matched:
            continue

        aliases = ALIASES.get(r1, set())
        for r2 in r2_names - used:
            if r2 in aliases or r1 in ALIASES.get(r2, set()):
                role_map[r1] = r2
                used.add(r2)
                matched = True
                break
        if matched:
            continue

        role_map[r1] = None

    unmatched_r1 = [r for r, v in role_map.items() if v is None]
    unmatched_r2 = list(r2_names - used)
    if unmatched_r1 and len(unmatched_r1) == len(unmatched_r2):
        ordered_r2 = [r for r in l2.keys() if r in set(unmatched_r2)]
        for r1, r2 in zip(unmatched_r1, ordered_r2):
            role_map[r1] = r2
            used.add(r2)

    return role_map

def _compare_ops(ops1: list, ops2: list) -> tuple:
    if ops1 == ops2:
        return True, ""

    diffs = []
    max_len = max(len(ops1), len(ops2))

    for i in range(max_len):
        if i >= len(ops1):
            diffs.append(f"  [{i}] GT: (end) | Rep: {ops2[i]}")
        elif i >= len(ops2):
            diffs.append(f"  [{i}] GT: {ops1[i]} | Rep: (end)")
        elif ops1[i] != ops2[i]:
            diffs.append(f"  [{i}] GT: {ops1[i]} | Rep: {ops2[i]}")

    n_diff = len(diffs)
    detail = f"{n_diff} differences:\n" + "\n".join(diffs[:5])
    if n_diff > 5:
        detail += f"\n  ... and {n_diff - 5} more"

    return False, detail

def compare_via_lambda(gt_content: str, repaired_content: str,
                       include_events: bool = False) -> dict:
    gt_lambda = decompile(gt_content)
    rep_lambda = decompile(repaired_content)

    result = lambda_equiv(gt_lambda, rep_lambda, include_events=include_events)
    result["gt_lambda"] = gt_lambda
    result["rep_lambda"] = rep_lambda

    return result

def format_lambda(lambdas: OrderedDict) -> str:
    lines = []
    line_num = 1

    for role, data in lambdas.items():
        if data["knows"]:
            lines.append(f"{line_num}→Knows({role}, {', '.join(data['knows'])})")
            line_num += 1

        for op in data["ops"]:
            if op.kind == 'Gen':
                lines.append(f"{line_num}→Gen({role}, {op.args[0]})")
            elif op.kind == 'Send':
                lines.append(f"{line_num}→Send({role}, ?, {op.args[0]})")
            elif op.kind == 'Recv':
                lines.append(f"{line_num}→Recv({role}, ?, {op.args[0]})")
            elif op.kind == 'Assign':
                lines.append(f"{line_num}→Op({role}, assign({op.args[0]}, {op.args[1]}))")
            elif op.kind == 'Check':
                lines.append(f"{line_num}→Check({role}, {op.args[0]}, {op.args[1]})")
            elif op.kind == 'Event':
                lines.append(f"{line_num}→Event({role}, {op.args[0]}({op.args[1]}))")
            else:
                lines.append(f"{line_num}→{op}")
            line_num += 1

    return "\n".join(lines)

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage:")
        print("  python -m protocase.lambda_decompile <P-file>              # decompile and print")
        print("  python -m protocase.lambda_decompile <GT-P> <Repaired-P>   # compare via lambda")
        sys.exit(1)

    with open(sys.argv[1], 'r', encoding='utf-8') as f:
        content1 = f.read()

    if len(sys.argv) == 2:
        # Decompile and print
        lambdas = decompile(content1)
        print(format_lambda(lambdas))
    else:
        # Compare two files
        with open(sys.argv[2], 'r', encoding='utf-8') as f:
            content2 = f.read()

        result = compare_via_lambda(content1, content2)
        print(f"Equivalent: {result['equivalent']}")
        print()
        print(result['summary'])
        print()
        print("--- GT lambda ---")
        print(format_lambda(result['gt_lambda']))
        print()
        print("--- Repaired lambda ---")
        print(format_lambda(result['rep_lambda']))
