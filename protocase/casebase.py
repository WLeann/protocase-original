# Load and parse the 18 benchmark R-files into a structured case base.

import os
import re

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_DIR = os.path.dirname(_THIS_DIR)
_BENCHMARK_DIR = os.path.join(_PROJECT_DIR, "benchmarks")

# DB key → display name mapping (same as batch_lambda.py)
DB_KEY_TO_NAME = {
    "running_ex": "Example",
    "nspk": "NSPK",
    "exercise": "Toy",
    "Denning_Sacco": "Denning-Sacco",
    "nssk": "NSSK",
    "or": "Otway-Rees",
    "Yahalom": "Yahalom",
    "kca": "Kao-Chow",
    "X509_1": "CCITT-X509",
    "Woo_Lam": "Woo-Lam",
    "splice": "SPLICE",
    "sigfox": "sigfox",
    "Neu_Stu": "Neuman-Stubblebine",
    "ssh": "SSH",
    "kemtls": "KEMTLS",
    "naxos": "Naxos",
    "lak": "LAK06",
    "edhoc": "EDHOC",
}
NAME_TO_DB_KEY = {v: k for k, v in DB_KEY_TO_NAME.items()}

def _parse_r_file(content: str) -> dict:
    meta = {}

    m = re.search(r'^builtins:\s*(.+)$', content, re.MULTILINE)
    meta["builtins"] = [b.strip() for b in m.group(1).split(',')] if m else []

    m = re.search(r'^functions:\s*(.+)$', content, re.MULTILINE)
    if m:
        funcs = []
        for item in m.group(1).split(','):
            item = item.strip()
            fm = re.match(r'(\w+)/(\d+)', item)
            if fm:
                funcs.append((fm.group(1), int(fm.group(2))))
        meta["functions"] = funcs
    else:
        meta["functions"] = []

    action_facts = set()
    for block in re.findall(r'--\[([^\]]+)\]->', content):
        for af in re.findall(r'(\w+)\s*\(', block):
            action_facts.add(af)
    for ev in re.findall(r'\bevent\s+(\w+)\s*\(', content):
        action_facts.add(ev)
    meta["action_facts"] = sorted(action_facts)

    lemma_names = re.findall(r'^\s*lemma\s+(\w+)', content, re.MULTILINE)
    meta["lemma_names"] = lemma_names

    lemma_types = []
    for name in lemma_names:
        lt = _classify_lemma(name, content)
        lemma_types.append(lt)
    meta["lemma_types"] = lemma_types

    meta["has_reveal"] = bool(re.search(r'\bReveal\b|\bCompromise\b|\bRevLtk\b|\bLtkReveal\b', content))

    meta["restrictions"] = re.findall(r'^\s*restriction\s+(\w+)', content, re.MULTILINE)

    primitives = set()
    prim_patterns = {
        'senc': r'\bsenc\b', 'sdec': r'\bsdec\b',
        'aenc': r'\baenc\b', 'adec': r'\badec\b',
        'sign': r'\bsign\b', 'verify': r'\bverify\b',
        'h': r'\bh\(', 'pk': r'\bpk\(',
        'mac': r'\bmac\(', 'kdf': r'\bkdf\(',
        'dh': r"'g'\s*\^",
        'xor': r'\bXOR\b|\bxor\b|\bXor\b',
    }
    for name, pat in prim_patterns.items():
        if re.search(pat, content):
            primitives.add(name)
    meta["crypto_primitives"] = sorted(primitives)

    rule_names = re.findall(r'^\s*rule\s+(\w+)', content, re.MULTILINE)
    roles = set()
    for rn in rule_names:
        base = re.sub(r'_\d+$', '', rn)
        if base.lower() in ('init', 'register_pk', 'get_pk', 'reveal_ltk',
                            'reveal_longterm_key', 'reveal_shortterm_key',
                            'secrecy_claim', 'keygen', 'setup'):
            continue
        roles.add(base)
    for pd in re.findall(r'^\s*let\s+(\w+)\s*\(', content, re.MULTILINE):
        roles.add(pd)
    meta["roles"] = sorted(roles)

    return meta

def _classify_lemma(name: str, content: str) -> str:
    name_lower = name.lower()
    if 'typing' in name_lower or 'sources' in name_lower or 'auto_typing' in name_lower:
        return 'typing'
    if 'execut' in name_lower or 'exist' in name_lower or 'setup' in name_lower or 'possible' in name_lower:
        return 'executability'
    if 'secre' in name_lower:
        return 'secrecy'
    if 'injective' in name_lower or 'inj' in name_lower:
        return 'injective_agreement'
    if 'agree' in name_lower or 'auth' in name_lower:
        return 'agreement'
    return 'other'

def _adapt_lemma_for_sapic(lemma_text: str) -> str:
    # In SAPIC+, sequential events get distinct timepoints unlike rule-based
    # models where co-temporal action facts share one. Convert co-temporal
    # Role constraints to existential quantifiers.
    formula_match = re.search(r'"([^"]*)"', lemma_text, re.DOTALL)
    if not formula_match:
        return lemma_text
    formula = formula_match.group(1)

    # Tamarin does not allow underscore-prefixed temporal vars (#_rv)
    new_formula = re.sub(
        r'\bRole\(([^)]+)\)\s*@\s*#?(\w+)',
        r'(Ex #rv. Role(\1) @rv)',
        formula,
    )
    if new_formula == formula:
        return lemma_text

    return lemma_text[:formula_match.start(1)] + new_formula + lemma_text[formula_match.end(1):]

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
        r'(lemma\s+\w+.*?"[^"]*")',
        r_content, re.DOTALL
    ):
        lemma_text = m.group(1).strip()
        if re.search(r'\[\s*sources\s*\]', lemma_text):
            continue
        lemma_text = _adapt_lemma_for_sapic(lemma_text)
        blocks.append(lemma_text)

    return '\n\n'.join(blocks)

def extract_lemma_events(r_content: str) -> list:
    events = set()
    builtins = {'Ex', 'All', 'not', 'K', 'KU', 'KD', 'Fr', 'In', 'Out',
                'Eq', 'true', 'false', 'let', 'in'}

    for m in re.finditer(r'lemma\s+\w+.*?"([^"]*)"', r_content, re.DOTALL):
        formula = m.group(1)
        for af in re.findall(r'(\w+)\s*\(', formula):
            if af not in builtins:
                events.add(af)
    return sorted(events)

def extract_rule_context(r_content: str) -> dict:
    rules = {}
    for m in re.finditer(
        r'rule\s+(\w+)\s*(?:\[[^\]]*\])?\s*:\s*(.*?)--\[',
        r_content, re.DOTALL
    ):
        rule_name = m.group(1)
        premise_block = m.group(2)

        id_vars = sorted(set(re.findall(r'\$(\w+)', premise_block)))

        ltk_facts = re.findall(r'!(?:LongtermKey|Ltk)\s*\(', premise_block)

        premise_facts = re.findall(r'(!?\w+)\s*\(', premise_block)

        rules[rule_name] = {
            "identities": len(id_vars),
            "identity_vars": id_vars,
            "ltk_count": len(ltk_facts),
            "premise_facts": premise_facts,
        }
    return rules

def extract_event_signatures(r_content: str) -> list:
    sigs = []
    seen = set()

    for m in re.finditer(
        r'rule\s+(\w+)\s*(?:\[[^\]]*\])?\s*:.*?--\[([^\]]*)\]\s*->',
        r_content, re.DOTALL
    ):
        rule_name = m.group(1)
        action_block = m.group(2)

        for af_match in re.finditer(
            r'(\w+)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)', action_block
        ):
            name = af_match.group(1)
            args = af_match.group(2).strip()
            if name in ('Eq', 'Fr', 'In', 'Out', 'true', 'false'):
                continue
            if name not in seen:
                seen.add(name)
                sigs.append({
                    "name": name,
                    "args_pattern": args,
                    "rule_name": rule_name,
                })

    return sigs

_INFRA_EVENT_NAMES = {
    'RevLtk', 'Reveal', 'LtkReveal', 'Compromise',
    'Register', 'OnlyOnce', 'KeyGen',
    'Honest', 'Eq',
}

def filter_event_signatures_for_sapic(sigs: list) -> list:
    filtered = []
    for sig in sigs:
        name = sig["name"]
        if name in _INFRA_EVENT_NAMES:
            continue
        if name.startswith('IN_') or name.startswith('OUT_'):
            continue
        args = sig["args_pattern"]
        args = re.sub(r'\$(\w)', r'\1', args)   # $R → R
        args = re.sub(r'~(\w)', r'\1', args)    # ~nr → nr
        filtered.append({
            "name": name,
            "args_pattern": args,
            "rule_name": sig["rule_name"],
        })
    return filtered

def retain_case(case_base: dict, name: str, repaired_content: str,
                err_vector: dict = None, ops_applied: list = None) -> dict:
    meta = _parse_r_file(repaired_content)

    new_case = {
        "name": name,
        "db_key": NAME_TO_DB_KEY.get(name, name),
        "r_path": None,
        "r_content": repaired_content,
        "retained": True,
        "err_vector": err_vector or {},
        "ops_applied": ops_applied or [],
        **meta,
    }

    retain_key = f"{name}_retained"
    case_base[retain_key] = new_case

    return new_case

def load_case_base() -> dict:
    case_base = {}

    for db_key, name in DB_KEY_TO_NAME.items():
        r_filename = f"{name}-R.spthy"
        r_path = os.path.join(_BENCHMARK_DIR, r_filename)

        if not os.path.exists(r_path):
            continue

        with open(r_path, "r", encoding="utf-8") as f:
            r_content = f.read()

        meta = _parse_r_file(r_content)
        case_base[name] = {
            "name": name,
            "db_key": db_key,
            "r_path": r_path,
            "r_content": r_content,
            **meta,
        }

    return case_base

if __name__ == "__main__":
    cb = load_case_base()
    print(f"Case base: {len(cb)} protocols\n")

    for name, case in sorted(cb.items()):
        print(f"=== {name} (db_key={case['db_key']}) ===")
        print(f"  builtins:    {', '.join(case['builtins']) or '(none)'}")
        print(f"  functions:   {case['functions'] or '(none)'}")
        print(f"  crypto:      {', '.join(case['crypto_primitives'])}")
        print(f"  roles:       {', '.join(case['roles'])}")
        print(f"  action_facts: {', '.join(case['action_facts'])}")
        print(f"  lemmas:      {list(zip(case['lemma_names'], case['lemma_types']))}")
        print(f"  has_reveal:  {case['has_reveal']}")
        print(f"  restrictions: {case['restrictions']}")
        print()
