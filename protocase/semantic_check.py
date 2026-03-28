# Structural semantic comparison between protocol models.

import re
from collections import Counter, defaultdict

def parse_p_events(content: str) -> dict:
    roles = {}

    proc_pattern = re.compile(
        r'^let\s+(\w+)\s*\(([^)]*)\)\s*=',
        re.MULTILINE
    )
    matches = list(proc_pattern.finditer(content))

    for i, m in enumerate(matches):
        name = m.group(1)
        start = m.end()

        if i + 1 < len(matches):
            end = matches[i + 1].start()
        else:
            rest = content[start:]
            end_m = re.search(r'^(process:|restriction\s|lemma\s|rule\s)', rest, re.MULTILINE)
            end = start + end_m.start() if end_m else len(content)

        body = content[start:end]

        events = []
        for em in re.finditer(r'\bevent\s+(\w+)\s*\(([^)]*(?:\([^)]*\)[^)]*)*)\)', body):
            ev_name = em.group(1)
            ev_args = em.group(2).strip()
            events.append((ev_name, ev_args))

        roles[name] = events

    return roles

_INFRA_RULE_KEYWORDS = {
    'Init', 'Reveal', 'Register', 'KeyGen', 'Compromise',
    'Generate', 'Get_pk', 'Secrecy_claim',
}

_INFRA_EVENTS = {
    'KeyGen', 'Compromise', 'Eq', 'Neq',
    'OnlyOnce', 'Register', 'Honest',
    'RevLtk', 'Reveal', 'LtkReveal',
}

def _is_infra_rule(name: str) -> bool:
    for kw in _INFRA_RULE_KEYWORDS:
        if name == kw or name.startswith(kw + '_') or name.startswith(kw.lower() + '_'):
            return True
    if name.lower() in {k.lower() for k in _INFRA_RULE_KEYWORDS}:
        return True
    return False

def _extract_role_from_rule(rule_name: str) -> str:
    if '_' in rule_name:
        return rule_name.split('_')[0]

    m = re.match(r'^([A-Z])([a-z])', rule_name)
    if m:
        return m.group(1)

    return rule_name

def parse_r_events(content: str) -> dict:
    roles = defaultdict(list)

    rule_pattern = re.compile(
        r'rule\s+(\w+)\s*(?:\[[^\]]*\])?\s*:'  # rule name + optional attributes
        r'.*?'                                    # premises
        r'--\[([^\]]*)\]\s*->',                   # action facts
        re.DOTALL
    )

    for m in rule_pattern.finditer(content):
        rule_name = m.group(1)
        action_block = m.group(2)

        if _is_infra_rule(rule_name):
            continue

        role = _extract_role_from_rule(rule_name)

        events_found = []
        for em in re.finditer(r'(\w+)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)', action_block):
            ev_name = em.group(1)
            ev_args = em.group(2).strip()
            if ev_name in _INFRA_EVENTS:
                continue
            events_found.append((ev_name, ev_args))

        if events_found:
            roles[role].extend(events_found)

    return dict(roles)

def _normalize_role(name: str) -> str:
    return name.lower().rstrip('_')

def build_role_map(p_roles: dict, r_roles: dict) -> dict:
    role_map = {}
    p_names = list(p_roles.keys())
    used_p = set()

    infra_p = {'CompromiseLtk', 'CompromiseStk', 'Compromise', 'RevealLtk'}
    p_candidates = [n for n in p_names if n not in infra_p]

    for r_role in sorted(r_roles.keys()):
        matched = None
        rl = r_role.lower()

        for p_name in p_candidates:
            if p_name not in used_p and p_name.lower() == rl:
                matched = p_name
                break

        if not matched and len(r_role) == 1:
            for p_name in p_candidates:
                if p_name not in used_p and p_name[0].upper() == r_role[0].upper():
                    matched = p_name
                    break

        if not matched and len(r_role) > 1:
            tail = r_role[-1]
            if tail.isupper():
                for p_name in p_candidates:
                    if p_name not in used_p and p_name.upper() == tail:
                        matched = p_name
                        break

        if not matched:
            for p_name in p_candidates:
                if p_name not in used_p and p_name.lower().startswith(rl):
                    matched = p_name
                    break

        if not matched:
            for p_name in p_candidates:
                if p_name not in used_p and p_name.lower() in rl:
                    matched = p_name
                    break

        if matched:
            used_p.add(matched)
        role_map[r_role] = matched

    return role_map

def semantic_diff(p_content: str, r_content: str) -> dict:
    p_roles = parse_p_events(p_content)
    r_roles = parse_r_events(r_content)
    role_map = build_role_map(p_roles, r_roles)

    missing = {}
    extra = {}
    matched = {}

    for r_role, r_events in r_roles.items():
        p_role = role_map.get(r_role)
        if not p_role:
            if r_events:
                missing[r_role] = r_events
            continue

        p_events = p_roles.get(p_role, [])

        r_names = [e[0] for e in r_events]
        p_names = [e[0] for e in p_events]

        r_counts = Counter(r_names)
        p_counts = Counter(p_names)

        role_missing = []
        role_matched = []
        for name, r_cnt in r_counts.items():
            p_cnt = p_counts.get(name, 0)
            if p_cnt >= r_cnt:
                for e in r_events:
                    if e[0] == name:
                        role_matched.append(e)
            else:
                deficit = r_cnt - p_cnt
                count = 0
                for e in r_events:
                    if e[0] == name and count < deficit:
                        role_missing.append(e)
                        count += 1
                for e in r_events:
                    if e[0] == name and count >= deficit:
                        role_matched.append(e)

        role_extra = []
        for name, p_cnt in p_counts.items():
            r_cnt = r_counts.get(name, 0)
            if p_cnt > r_cnt:
                surplus = p_cnt - r_cnt
                count = 0
                for e in p_events:
                    if e[0] == name and count < surplus:
                        role_extra.append(e)
                        count += 1

        if role_missing:
            missing[r_role] = role_missing
        if role_extra:
            extra[r_role] = role_extra
        if role_matched:
            matched[r_role] = role_matched

    ok = len(missing) == 0

    lines = []
    for r_role in sorted(r_roles.keys()):
        p_role = role_map.get(r_role, '?')
        m = missing.get(r_role, [])
        e = extra.get(r_role, [])
        mt = matched.get(r_role, [])
        status = "OK" if not m else f"MISSING {len(m)}"
        lines.append(f"  {r_role} → {p_role}: {status}"
                      f" (matched={len(mt)}, extra={len(e)})")
        for ev in m:
            lines.append(f"    - MISSING: event {ev[0]}({ev[1]})")
        for ev in e:
            lines.append(f"    + EXTRA:   event {ev[0]}({ev[1]})")

    summary = "\n".join(lines) if lines else "  (no roles to compare)"

    return {
        "p_roles": p_roles,
        "r_roles": r_roles,
        "role_map": role_map,
        "missing": missing,
        "extra": extra,
        "matched": matched,
        "ok": ok,
        "summary": summary,
    }

def evaluate_repair(repaired_content: str, r_content: str,
                    protocol_name: str = "") -> dict:
    diff = semantic_diff(repaired_content, r_content)

    total_expected = sum(len(evts) for evts in diff["r_roles"].values())
    total_matched = sum(len(evts) for evts in diff["matched"].values())
    total_missing = sum(len(evts) for evts in diff["missing"].values())
    total_extra = sum(len(evts) for evts in diff["extra"].values())

    per_role = []
    for r_role in sorted(diff["r_roles"].keys()):
        p_role = diff["role_map"].get(r_role, "?")
        per_role.append({
            "r_role": r_role,
            "p_role": p_role,
            "expected": len(diff["r_roles"][r_role]),
            "matched": len(diff["matched"].get(r_role, [])),
            "missing": [e[0] for e in diff["missing"].get(r_role, [])],
            "extra": [e[0] for e in diff["extra"].get(r_role, [])],
        })

    return {
        "protocol": protocol_name,
        "semantic_ok": diff["ok"],
        "total_expected": total_expected,
        "total_matched": total_matched,
        "total_missing": total_missing,
        "total_extra": total_extra,
        "per_role": per_role,
        "details": diff["summary"],
    }

def compare_p_files(original_p: str, repaired_p: str,
                    protocol_name: str = "") -> dict:
    gt_roles = parse_p_events(original_p)
    rep_roles = parse_p_events(repaired_p)

    infra = {'CompromiseLtk', 'CompromiseStk', 'Compromise', 'RevealLtk'}

    per_role = []
    total_gt = 0
    total_matched = 0
    total_missing = 0
    total_extra = 0

    all_roles = set(gt_roles.keys()) | set(rep_roles.keys())
    for role in sorted(all_roles):
        if role in infra:
            continue

        gt_events = gt_roles.get(role, [])
        rep_events = rep_roles.get(role, [])

        gt_names = Counter(e[0] for e in gt_events)
        rep_names = Counter(e[0] for e in rep_events)

        missing = []
        matched_count = 0
        for name, gt_cnt in gt_names.items():
            rep_cnt = rep_names.get(name, 0)
            m = min(gt_cnt, rep_cnt)
            matched_count += m
            if rep_cnt < gt_cnt:
                deficit = gt_cnt - rep_cnt
                count = 0
                for e in gt_events:
                    if e[0] == name and count < deficit:
                        missing.append(e)
                        count += 1

        extra = []
        for name, rep_cnt in rep_names.items():
            gt_cnt = gt_names.get(name, 0)
            if rep_cnt > gt_cnt:
                surplus = rep_cnt - gt_cnt
                count = 0
                for e in rep_events:
                    if e[0] == name and count < surplus:
                        extra.append(e)
                        count += 1

        total_gt += sum(gt_names.values())
        total_matched += matched_count
        total_missing += len(missing)
        total_extra += len(extra)

        per_role.append({
            "role": role,
            "gt_events": gt_events,
            "repaired_events": rep_events,
            "missing": missing,
            "extra": extra,
        })

    ok = total_missing == 0

    lines = []
    for r in per_role:
        n_gt = len(r["gt_events"])
        n_rep = len(r["repaired_events"])
        n_miss = len(r["missing"])
        status = "OK" if n_miss == 0 else f"MISSING {n_miss}"
        lines.append(f"  {r['role']}: {status} (GT={n_gt}, repaired={n_rep})")
        for ev in r["missing"]:
            lines.append(f"    - MISSING: event {ev[0]}({ev[1]})")
        for ev in r["extra"]:
            lines.append(f"    + EXTRA:   event {ev[0]}({ev[1]})")

    return {
        "protocol": protocol_name,
        "semantic_ok": ok,
        "per_role": per_role,
        "total_gt": total_gt,
        "total_matched": total_matched,
        "total_missing": total_missing,
        "total_extra": total_extra,
        "details": "\n".join(lines),
    }

if __name__ == "__main__":
    import sys
    import os

    if len(sys.argv) < 3:
        print("Usage: python -m protocase.semantic_check <repaired-P> <GT-P-or-R>")
        print("  If GT is a P-file: uses P-vs-P comparison (recommended)")
        print("  If GT is an R-file: uses P-vs-R comparison (approximate)")
        sys.exit(1)

    repaired_path, gt_path = sys.argv[1], sys.argv[2]
    name = os.path.basename(repaired_path).replace('-P.spthy', '').replace('.spthy', '')

    with open(repaired_path, 'r', encoding='utf-8') as f:
        repaired = f.read()
    with open(gt_path, 'r', encoding='utf-8') as f:
        gt = f.read()

    # Detect if GT is a P-file or R-file
    if '-R.spthy' in gt_path or '_R' in os.path.basename(gt_path):
        print(f"Protocol: {name}  (P-vs-R comparison)")
        result = evaluate_repair(repaired, gt, name)
        print(f"Semantic OK: {result['semantic_ok']}")
        print(f"Events: {result['total_matched']}/{result['total_expected']} matched, "
              f"{result['total_missing']} missing, {result['total_extra']} extra")
    else:
        print(f"Protocol: {name}  (P-vs-P comparison)")
        result = compare_p_files(gt, repaired, name)
        print(f"Semantic OK: {result['semantic_ok']}")
        print(f"Events: {result['total_matched']}/{result['total_gt']} matched, "
              f"{result['total_missing']} missing, {result['total_extra']} extra")

    print()
    print(result['details'])
