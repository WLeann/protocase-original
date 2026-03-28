# CBR retrieval via weighted Jaccard similarity.

from protocase.casebase import load_case_base
from protocase.detect import detect_file

import os

_ERROR_WEIGHTS = {
    "E1": 1.0,
    "E2": 1.0,
    "E3": 0.5,
    "E4": 0.5,
    "E5": 3.0,
    "E6": 2.0,
    "E7": 0.0,
    "E8": 0.0,
    "E9": 0.0,
    "E10": 0.0,
}

_ALL_CRYPTO = ['senc', 'sdec', 'aenc', 'adec', 'sign', 'verify', 'h', 'pk', 'mac', 'kdf', 'dh', 'xor']

_ALL_BUILTINS = ['symmetric-encryption', 'asymmetric-encryption', 'signing',
                 'hashing', 'diffie-hellman', 'xor', 'multiset']

def _weighted_jaccard(vec_a: dict, vec_b: dict, weights: dict) -> float:
    numerator = 0.0
    denominator = 0.0
    for key in vec_a:
        w = weights.get(key, 1.0)
        a = float(vec_a[key])
        b = float(vec_b[key])
        numerator += w * min(a, b)
        denominator += w * max(a, b)
    if denominator == 0:
        return 1.0  # both empty
    return numerator / denominator

def _structural_similarity(query_content: str, case: dict) -> float:
    import re

    prim_patterns = {
        'senc': r'\bsenc\b', 'sdec': r'\bsdec\b',
        'aenc': r'\baenc\b', 'adec': r'\badec\b',
        'sign': r'\bsign\b', 'verify': r'\bverify\b',
        'h': r'\bh\(', 'pk': r'\bpk\(',
        'mac': r'\bmac\(', 'kdf': r'\bkdf\(',
        'dh': r"'g'\s*\^",
        'xor': r'\bXOR\b|\bxor\b',
    }
    query_crypto = set()
    for name, pat in prim_patterns.items():
        if re.search(pat, query_content):
            query_crypto.add(name)
    case_crypto = set(case.get("crypto_primitives", []))

    if query_crypto or case_crypto:
        crypto_sim = len(query_crypto & case_crypto) / len(query_crypto | case_crypto)
    else:
        crypto_sim = 1.0

    m = re.search(r'^builtins:\s*(.+)$', query_content, re.MULTILINE)
    query_builtins = set(b.strip() for b in m.group(1).split(',')) if m else set()
    case_builtins = set(case.get("builtins", []))

    if query_builtins or case_builtins:
        builtin_sim = len(query_builtins & case_builtins) / len(query_builtins | case_builtins)
    else:
        builtin_sim = 1.0

    query_roles = set(re.findall(r'^\s*let\s+(\w+)\s*\(', query_content, re.MULTILINE))
    case_roles = set(case.get("roles", []))
    n_query = max(len(query_roles), 1)
    n_case = max(len(case_roles), 1)
    role_sim = min(n_query, n_case) / max(n_query, n_case)

    return 0.5 * crypto_sim + 0.3 * builtin_sim + 0.2 * role_sim

def retrieve(err_vector: dict, query_content: str, exclude_name: str = None,
             case_base: dict = None) -> tuple:
    if case_base is None:
        case_base = load_case_base()

    _THIS_DIR = os.path.dirname(os.path.abspath(__file__))
    _PROJECT_DIR = os.path.dirname(_THIS_DIR)
    baseline_dir = os.path.join(_PROJECT_DIR, "baseline_autoSM")

    best_name = None
    best_score = -1.0
    best_content = ""

    for name, case in case_base.items():
        if name == exclude_name:
            continue
        if exclude_name and name == f"{exclude_name}_retained":
            continue

        if case.get("err_vector"):
            case_err = case["err_vector"]
        else:
            baseline_path = os.path.join(baseline_dir, f"{name}.spthy")
            if os.path.exists(baseline_path):
                case_err = detect_file(baseline_path)
            else:
                case_err = {f"E{i}": True for i in range(1, 11)}

        err_sim = _weighted_jaccard(err_vector, case_err, _ERROR_WEIGHTS)

        struct_sim = _structural_similarity(query_content, case)

        score = 0.4 * err_sim + 0.6 * struct_sim

        if score > best_score:
            best_score = score
            best_name = name
            best_content = case["r_content"]

    return best_name, best_content, best_score

if __name__ == "__main__":
    import sys

    baseline_dir = None
    if len(sys.argv) >= 2:
        baseline_dir = sys.argv[1]
    else:
        _THIS_DIR = os.path.dirname(os.path.abspath(__file__))
        _PROJECT_DIR = os.path.dirname(_THIS_DIR)
        baseline_dir = os.path.join(_PROJECT_DIR, "baseline_autoSM")

    cb = load_case_base()

    print(f"{'Query':<22} {'Retrieved':<22} Score")
    print("-" * 55)

    files = sorted(
        os.path.join(baseline_dir, f)
        for f in os.listdir(baseline_dir)
        if f.endswith('.spthy')
    )

    for fpath in files:
        name = os.path.splitext(os.path.basename(fpath))[0]
        with open(fpath, "r", encoding="utf-8") as f:
            content = f.read()
        err = detect_file(fpath)
        retrieved_name, _, score = retrieve(err, content, exclude_name=name, case_base=cb)
        print(f"{name:<22} {retrieved_name or '(none)':<22} {score:.3f}")
