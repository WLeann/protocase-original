# Phase 2: LLM-assisted repair for crypto primitives, message tags, and action facts.

import re

from protocase.llm import call_llm, extract_spthy
from protocase.casebase import filter_event_signatures_for_sapic

_SYSTEM = """You are a Tamarin prover expert specializing in SAPIC+ process calculus models.
Your PRIMARY task is inserting `event` statements into process definitions — a model without events cannot verify any security property.
You also fix crypto primitives and syntax issues. Output ONLY the complete .spthy file, no explanations."""

_PROMPT_TEMPLATE = """Below is a SAPIC+ protocol model that needs repair, followed by a reference model of a similar protocol.

## Current model (needs repair):
```spthy
{current_model}
```

## Reference model (correct, similar protocol):
```spthy
{reference_model}
```

**NOTE**: The reference model uses Tamarin *multiset rewriting rules* (rule Name: [premises] --[actions]-> [conclusions]).
Your current model uses *SAPIC+ process calculus* (let Role(params) = ... 0). These are different paradigms.
Learn the *protocol logic and event placement* from the reference, but write SAPIC+ syntax.
In rules, events are action facts in `--[ Event(...) ]->`. In SAPIC+, events are `event Event(...);` statements inside process bodies.

## Detected issues to fix:
{issues}

{event_spec}

## SAPIC+ syntax rules (MUST follow):
- Event syntax: `event EventName(args);` with SEMICOLON, NOT `[event ...]` brackets
- Let binding: `let x = expr in` (with `in` keyword)
- Process termination: `0` (zero)
- Conditionals: `if x = y then ... else ...` (no brackets around event)
- Tuple: `<a, b, c>` with angle brackets
- Do NOT use `fst()` or `snd()` — use pattern matching: `let <x, y> = tuple in`
- Do NOT add lemmas, restrictions, or adversary rules (those will be added separately)

## Instructions (in priority order):
1. **HIGHEST PRIORITY — Insert event statements**: Every role process MUST contain the required `event` statements listed above. Each event must appear as a standalone statement inside the process body (e.g., `event Running_A(idA, idB, <Na, Nb>);`). Do NOT skip any required events. A model without events is USELESS.
2. **VARIABLE SCOPE**: Each event may ONLY use variables that are bound in the enclosing process — parameters, `new` bindings, `let` bindings, or `in()` patterns. Do NOT reference variables from other processes. If the other party's identity is not available, extract it from a received message via pattern matching (e.g., `let <idB, data> = sdec(msg, key) in`).
3. **NO EXTRA EVENTS**: ONLY insert the events listed in the REQUIRED EVENT STATEMENTS section. Do NOT add extra events unless they are explicitly listed.
4. Fix the crypto/syntax issues listed above while preserving the overall protocol structure.
5. Keep the SAPIC+ process calculus style (let...in, process: block, etc.).
6. Do NOT change the theory name or the process block structure unless necessary.
7. Output the COMPLETE fixed .spthy file inside a ```spthy code block.
"""

def _describe_issues(err_vector: dict) -> str:
    descriptions = []

    if err_vector.get("E5"):
        descriptions.append(
            "**Broken crypto primitives (E5):** Some cryptographic operations are incorrect. "
            "Check for and fix:\n"
            "  - **Hash inversion**: `let h(=k) = val in` is WRONG — hash is one-way and cannot be "
            "pattern-matched. Replace with equality check: `if val = h(k) then ...`\n"
            "  - **Missing destructors**: Use `adec()` for `aenc()`, `sdec()` for `senc()`, `verify()` for `sign()`\n"
            "  - **Placeholder constants**: Replace strings like `'encData'`, `'decrypted_msg'` with actual crypto operations\n"
            "  - **pk() as DH secret**: `pk(sk)` is for asymmetric encryption, NOT Diffie-Hellman. Use `'g'^sk` for DH."
        )

    if err_vector.get("E6"):
        descriptions.append(
            "**Missing message tags (E6):** Ciphertexts lack distinguishing tags. "
            "Add string constant tags ('1', '2', etc.) as the first element of encrypted tuples, "
            "e.g., senc(<'1', Na, A>, K) instead of senc(<Na, A>, K). "
            "Reference the tag patterns used in the reference model."
        )

    if err_vector.get("E9"):
        descriptions.append(
            "**Missing action facts (E9):** The model has no Running/Commit/Secret events. "
            "Insert appropriate event annotations in the process definitions:\n"
            "  - `event Running_Role(A, B, <key_material>)` before sending the final message\n"
            "  - `event Commit_Role(A, B, <key_material>)` after receiving and verifying\n"
            "  - `event Secret(A, B, key)` after key derivation\n"
            "Reference the event patterns in the reference model."
        )

    if not descriptions:
        descriptions.append("No specific Phase 2 issues detected. Return the model as-is.")

    return "\n\n".join(descriptions)

def _format_event_spec(event_signatures: list) -> str:
    if not event_signatures:
        return ""

    lines = ["## REQUIRED EVENT STATEMENTS (CRITICAL — must ALL appear in the output):"]
    lines.append("")
    lines.append(f"You MUST insert ALL {len(event_signatures)} events below into the process definitions.")
    lines.append("Each event is a standalone SAPIC+ statement: `event Name(args);`")
    lines.append("")
    lines.append("**Argument mapping**: The argument names below come from the reference model's rules.")
    lines.append("Map them to the corresponding SAPIC+ variables in your process:")
    lines.append("  e.g., if the reference says `Running(A, B, <na, nb>)` and your process has")
    lines.append("  variables `idA`, `idB`, `Na`, `Nb`, then write `event Running(idA, idB, <Na, Nb>);`")
    lines.append("")

    for sig in event_signatures:
        name = sig["name"]
        args = sig["args_pattern"]
        hint = _event_placement_hint(name)
        lines.append(f"- `event {name}({args});` — {hint}")

    lines.append("")
    lines.append("### Event placement rules:")
    lines.append("- `Running_X` / `RunningX`: BEFORE the role sends its key/final message")
    lines.append("- `Commit_X` / `CommitX`: AFTER the role receives and verifies the final message")
    lines.append("- `Secret`: AFTER the session key is derived/available")
    lines.append("- `Server` / `Serveur` events: in the Server process after key generation")
    lines.append("- Each event MUST use only variables bound in the enclosing process")
    lines.append("")
    lines.append("### Example — inserting events into a SAPIC+ process:")
    lines.append("```")
    lines.append("let Alice(idA, Kas, idB) =")
    lines.append("  new Na;")
    lines.append("  out(<idA, Na>);")
    lines.append("  in(response);")
    lines.append("  let <Nb, Kab> = sdec(response, Kas) in")
    lines.append("  event Running_A(idA, idB, <Na, Nb>);   // ← BEFORE sending")
    lines.append("  event Secret(idA, idB, Kab);            // ← AFTER key derived")
    lines.append("  out(senc(Nb, Kab));")
    lines.append("  0")
    lines.append("```")
    lines.append("")
    lines.append("**WARNING: If you omit ANY of these events, the security lemmas will be vacuously true (meaningless).**")
    lines.append(f"**Check your output: it must contain exactly {len(event_signatures)} event statements.**")

    return "\n".join(lines)

def _event_placement_hint(name: str) -> str:
    nl = name.lower()
    if 'running' in nl:
        return "place BEFORE the role sends its key/final message"
    if 'commit' in nl:
        return "place AFTER the role receives and verifies the final message"
    if 'secret' in nl:
        return "place AFTER the session key is derived/available"
    if 'sesskey' in nl:
        return "place in the client/initiator AFTER the session key is confirmed"
    if 'answer' in nl:
        return "place in the server AFTER processing the request"
    if nl.startswith('server') or nl.startswith('serveur'):
        return "place in the Server process after key generation/distribution"
    if 'clientkey' in nl or 'serverkey' in nl:
        return "place AFTER deriving the corresponding key"
    if 'accept' in nl:
        return "place AFTER the final verification step in the corresponding role"
    if 'init' in nl or 'create' in nl:
        return "place at the START of the role process, before protocol messages"
    if 'install' in nl:
        return "place AFTER the key is computed and ready to use"
    if 'fin' in nl or 'test' in nl:
        return "place at the END of the role after all verification steps"
    return "place at the appropriate protocol step in the matching role"

def _check_events_present(content: str, event_signatures: list) -> list:
    if not event_signatures:
        return []

    missing = []
    for sig in event_signatures:
        name = sig["name"]
        if not re.search(r'\bevent\s+' + re.escape(name) + r'\s*\(', content):
            missing.append(sig)
    return missing

_EVENT_RECOVERY_SYSTEM = """You are a Tamarin prover expert. You insert event statements into SAPIC+ protocol models.
Every event argument MUST be a variable that is in scope (bound by process parameters, `new`, `let`, or `in()`).
Output ONLY the complete .spthy file with events inserted. No explanations."""

_EVENT_RECOVERY_TEMPLATE = """The SAPIC+ model below is missing {missing_count} required event statement(s) for security verification.
Insert ALL the listed events at the correct positions in the process definitions.

## Model (needs event insertion):
```spthy
{model}
```

## MISSING EVENTS — you MUST insert ALL {missing_count} of these:
{event_list}

## Rules:
1. Each event is a SAPIC+ statement: `event EventName(args);` (with semicolon)
2. Running/RunningX: insert BEFORE the role sends its key/final message
3. Commit/CommitX: insert AFTER the role receives and verifies a message
4. Secret: insert AFTER the session key (Kab, K, etc.) becomes available
5. **CRITICAL — variable scope**: Every event argument MUST be a variable bound in the enclosing process
   (parameters, `new` bindings, `let` bindings, or `in()` patterns). Check the process header
   `let RoleName(param1, param2, ...) =` and the body for available variables.
   If the other party's identity is NOT directly available, use a process parameter (e.g., `pkB`) or
   extract it from a received message (e.g., `let idA = msg1 in`).
6. Map argument names to the SAPIC+ variables in scope at the insertion point
   (e.g., reference says `Secret(A, B, kab)` → use your process variables `event Secret(idA, idB, Kab);`)
7. Insert inside `let RoleName(...) = ...` process definitions, NOT in the `process:` block
8. Do NOT add lemmas, restrictions, or rules
9. Do NOT change any existing code — ONLY add event statements

## Example:
Before:
```
let Alice(idA, Kas, idB) =
  new Na; out(<idA, Na>);
  in(resp); let <Kab, =Na> = sdec(resp, Kas) in
  out(senc(<'done'>, Kab)); 0
```
After (with events inserted):
```
let Alice(idA, Kas, idB) =
  new Na; out(<idA, Na>);
  in(resp); let <Kab, =Na> = sdec(resp, Kas) in
  event Running_A(idA, idB, <Na, Kab>);
  event Secret(idA, idB, Kab);
  out(senc(<'done'>, Kab)); 0
```

Output the COMPLETE model with ALL events inserted inside a ```spthy code block.
"""

def phase2(clean_content: str, case_r_content: str, err_vector: dict,
           model: str = "deepseek-chat",
           event_signatures: list = None) -> str:
    phase2_errors = {k: v for k, v in err_vector.items() if k in ("E5", "E6", "E9")}
    if not any(phase2_errors.values()):
        return clean_content

    issues = _describe_issues(err_vector)

    filtered_sigs = []
    if event_signatures:
        filtered_sigs = filter_event_signatures_for_sapic(event_signatures)

    event_spec = ""
    if filtered_sigs:
        event_spec = _format_event_spec(filtered_sigs)

    prompt = _PROMPT_TEMPLATE.format(
        current_model=clean_content,
        reference_model=case_r_content,
        issues=issues,
        event_spec=event_spec,
    )

    response = call_llm(prompt, model=model, system=_SYSTEM)
    repaired = extract_spthy(response)

    if 'theory' not in repaired or 'begin' not in repaired or 'end' not in repaired:
        repaired = clean_content

    if filtered_sigs:
        missing = _check_events_present(repaired, filtered_sigs)
        if missing:
            repaired = _event_recovery(repaired, missing, model=model)

    return repaired

def _event_recovery(content: str, missing_sigs: list, model: str) -> str:
    event_lines = []
    for sig in missing_sigs:
        name = sig["name"]
        args = sig["args_pattern"]
        hint = _event_placement_hint(name)
        event_lines.append(f"- `event {name}({args});` — {hint}")

    event_list = "\n".join(event_lines)

    prompt = _EVENT_RECOVERY_TEMPLATE.format(
        model=content,
        event_list=event_list,
        missing_count=len(missing_sigs),
    )

    response = call_llm(prompt, model=model, system=_EVENT_RECOVERY_SYSTEM,
                        temperature=0.1)
    recovered = extract_spthy(response)

    if 'theory' not in recovered or 'begin' not in recovered or 'end' not in recovered:
        return content

    return recovered
