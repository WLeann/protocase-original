# Error detector (E1-E10) for LLM-generated Tamarin/SAPIC+ models.

import re

def detect(content: str) -> dict:
    return {
        "E1": _detect_e1(content),
        "E2": _detect_e2(content),
        "E3": _detect_e3(content),
        "E4": _detect_e4(content),
        "E5": _detect_e5(content),
        "E6": _detect_e6(content),
        "E7": _detect_e7(content),
        "E8": _detect_e8(content),
        "E9": _detect_e9(content),
        "E10": _detect_e10(content),
    }

def detect_file(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return detect(f.read())

def _detect_e1(content: str) -> bool:
    functions_line = _get_functions_line(content)
    if functions_line and re.search(r'\bid/\d', functions_line):
        return True
    body = _get_process_and_defs(content)
    if re.search(r'\bid\s*\(', body):
        return True
    return False

def _detect_e2(content: str) -> bool:
    proc_block = _get_process_block(content)
    if not proc_block:
        return False

    let_vars = set(re.findall(r'\blet\s+(\w+)\s*=', proc_block))
    if not let_vars:
        return False

    invocations = re.findall(r'!?\s*(\w+)\s*\(([^)]+)\)', proc_block)

    proc_defs = set(re.findall(r'^\s*let\s+(\w+)\s*\(', content, re.MULTILINE))

    for proc_name, args_str in invocations:
        if proc_name not in proc_defs:
            continue
        args = [a.strip() for a in args_str.split(',')]
        for arg in args:
            if arg in let_vars:
                return True
    return False

def _detect_e3(content: str) -> bool:
    builtins = _get_builtins(content)
    return len(builtins) >= 4

def _detect_e4(content: str) -> bool:
    functions_line = _get_functions_line(content)
    if functions_line:
        if 'placeholder/0' in functions_line:
            return True
        if re.search(r'\bhash/1\b', functions_line):
            builtins = _get_builtins(content)
            if 'hashing' in builtins:
                return True
    if '// Cannot construct' in content:
        return True
    return False

def _detect_e5(content: str) -> bool:
    if re.search(r'\blet\s+(?:hash|h)\s*\([^)]*\)\s*=', content):
        return True
    if 'decap(' in content:
        if not re.search(r'\bdecap/\d\s*\[destructor\]', content):
            return True
    if '// Cannot construct' in content:
        return True
    if re.search(r"'encData'|'sgnData'|'decrypted_msg'|'extracted_name'|'comparison_result'|'verification_result'", content):
        return True
    pk_vars = set(re.findall(r'\blet\s+(\w+)\s*=\s*pk\s*\(', content))
    for var in pk_vars:
        if re.search(r'\^' + re.escape(var) + r'\b', content):
            return True
    return False

def _detect_e6(content: str) -> bool:
    body = _get_process_and_defs(content)
    enc_calls = re.findall(r'(?:senc|aenc)\s*[\(<{]([^)}>]+)', body)
    if not enc_calls:
        return False
    for enc_args in enc_calls:
        if re.search(r"'[^']+'\s*,", enc_args):
            return False
    return True

def _detect_e7(content: str) -> bool:
    return not bool(re.search(r'^\s*lemma\s+\w+', content, re.MULTILINE))

def _detect_e8(content: str) -> bool:
    if re.search(r'\bReveal\b', content):
        return False
    if re.search(r'\bCompromise\b', content):
        return False
    return True

def _detect_e9(content: str) -> bool:
    body = _get_process_and_defs(content)
    if re.search(r'\bevent\s+\w+\s*\(', body):
        events = re.findall(r'\bevent\s+(\w+)\s*\(', body)
        meaningful = [e for e in events if not e.startswith('Honest')]
        if meaningful:
            return False
    if re.search(r'--\[\s*\w+\s*\(', body):
        return False
    return True

def _detect_e10(content: str) -> bool:
    return not bool(re.search(r'^\s*restriction\s+\w+', content, re.MULTILINE))

def _get_functions_line(content: str) -> str:
    m = re.search(r'^functions:\s*(.+)$', content, re.MULTILINE)
    return m.group(0) if m else ""

def _get_builtins(content: str) -> list:
    m = re.search(r'^builtins:\s*(.+)$', content, re.MULTILINE)
    if not m:
        return []
    return [b.strip() for b in m.group(1).split(',')]

def _get_process_block(content: str) -> str:
    m = re.search(r'^process:\s*\n(.*?)(?=^end\b)', content, re.MULTILINE | re.DOTALL)
    return m.group(1) if m else ""

def _get_process_and_defs(content: str) -> str:
    m = re.search(r'^begin\s*\n(.*?)^end\b', content, re.MULTILINE | re.DOTALL)
    if not m:
        return content
    body = m.group(1)
    body = re.sub(r'^builtins:.*$', '', body, flags=re.MULTILINE)
    body = re.sub(r'^functions:.*$', '', body, flags=re.MULTILINE)
    return body

if __name__ == "__main__":
    import sys
    import os

    if len(sys.argv) < 2:
        print("Usage: python detect.py <file_or_dir>")
        sys.exit(1)

    target = sys.argv[1]
    files = []
    if os.path.isdir(target):
        files = sorted(
            os.path.join(target, f)
            for f in os.listdir(target)
            if f.endswith('.spthy')
        )
    else:
        files = [target]

    errors = [f"E{i}" for i in range(1, 11)]
    print(f"{'Protocol':<22} " + " ".join(f"{e:>3}" for e in errors) + "  Total")
    print("-" * 70)

    totals = {e: 0 for e in errors}
    for f in files:
        name = os.path.splitext(os.path.basename(f))[0]
        result = detect_file(f)
        marks = []
        count = 0
        for e in errors:
            val = result[e]
            marks.append("  X" if val else "  .")
            if val:
                totals[e] += 1
                count += 1
        print(f"{name:<22} " + " ".join(marks) + f"  {count}")

    print("-" * 70)
    print(f"{'TOTAL':<22} " + " ".join(f"{totals[e]:>3}" for e in errors))
