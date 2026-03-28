# Phase 3: inject security lemmas, adversary model, and restrictions.

import re
from protocase.templates import generate_lemmas, generate_adversary, generate_restrictions

def _extract_action_facts(content: str) -> list:
    facts = set()
    for m in re.findall(r'\bevent\s+(\w+)\s*\(', content):
        facts.add(m)
    for block in re.findall(r'--\[([^\]]+)\]->', content):
        for af in re.findall(r'(\w+)\s*\(', block):
            facts.add(af)
    return sorted(facts)

def _extract_roles(content: str) -> list:
    return re.findall(r'^\s*let\s+(\w+)\s*\(', content, re.MULTILINE)

def _inject_before_end(content: str, block: str) -> str:
    if not block.strip():
        return content
    m = re.search(r'^end\b', content, re.MULTILINE)
    if m:
        pos = m.start()
        content = content[:pos] + block.rstrip() + "\n\n" + content[pos:]
    return content

def op7_inject_lemmas(content: str, action_facts: list = None,
                      roles: list = None) -> str:
    if action_facts is None:
        action_facts = _extract_action_facts(content)
    if roles is None:
        roles = _extract_roles(content)

    if re.search(r'^\s*lemma\s+\w+', content, re.MULTILINE):
        return content

    lemma_block = generate_lemmas(action_facts, roles)
    if lemma_block:
        content = _inject_before_end(content, "\n" + lemma_block + "\n")
    return content

def op8_inject_adversary(content: str) -> str:
    if re.search(r'\bReveal\b', content) or re.search(r'\bCompromise\b', content):
        return content

    adversary_block = generate_adversary(content)
    if adversary_block:
        content = _inject_before_end(content, "\n" + adversary_block + "\n")
    return content

def op10_inject_restrictions(content: str, case_restrictions: list = None) -> str:
    if re.search(r'^\s*restriction\s+\w+', content, re.MULTILINE):
        return content

    if case_restrictions is None:
        case_restrictions = []

    restriction_block = generate_restrictions(case_restrictions, content)
    if restriction_block:
        content = _inject_before_end(content, "\n" + restriction_block + "\n")
    return content

def _strip_existing_verification(content: str) -> str:
    content = re.sub(
        r'lemma\s+\w+.*?"[^"]*"',
        '', content, flags=re.DOTALL
    )
    content = re.sub(
        r'restriction\s+\w+\s*:.*?"[^"]*"',
        '', content, flags=re.DOTALL
    )
    content = re.sub(
        r'rule\s+(?:Reveal|Compromise)\w*\s*:.*?->\s*\[[^\]]*\]',
        '', content, flags=re.DOTALL
    )
    content = re.sub(r'\n{3,}', '\n\n', content)
    return content

def phase3(content: str, case_meta: dict = None,
           verification_block: str = None) -> str:
    if verification_block:
        content = _strip_existing_verification(content)
        content = _inject_before_end(content, "\n" + verification_block + "\n")
        return content

    case_restrictions = case_meta.get("restrictions", []) if case_meta else []

    content = op7_inject_lemmas(content)
    content = op8_inject_adversary(content)
    content = op10_inject_restrictions(content, case_restrictions)
    return content
