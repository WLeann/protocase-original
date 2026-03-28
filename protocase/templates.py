# Lemma, adversary, and restriction templates for Phase 3.

import re

def secrecy_lemma() -> str:
    return '''lemma Secrecy:
  "not(Ex A B m #i. Secret(A,B,m)@#i
       & (Ex #r. K(m)@#r)
       & not(Ex #r. Reveal(A)@#r)
       & not(Ex #r. Reveal(B)@#r))"'''

def agreement_lemma(role: str, peer: str) -> str:
    return f'''lemma agreement_{role}:
  "All A B t #i. Commit_{role}(A,B,t)@i
   ==> (Ex #j. Running_{peer}(A,B,t)@j & j<i)
       | (Ex #r. Reveal(A)@r)
       | (Ex #r. Reveal(B)@r)"'''

def inj_agreement_lemma(role: str, peer: str) -> str:
    return f'''lemma injectiveagreement_{role}:
  "All A B t #i. Commit_{role}(A,B,t)@i
   ==> (Ex #j. Running_{peer}(A,B,t)@j & j<i
        & not(Ex A2 B2 #i2. Commit_{role}(A2,B2,t)@i2 & not(#i2=#i)))
       | (Ex #r. Reveal(A)@r)
       | (Ex #r. Reveal(B)@r)"'''

def executability_lemma(role: str) -> str:
    return f'''lemma executability: exists-trace
  "Ex A B t #i. Commit_{role}(A,B,t)@#i
   & not(Ex #r. Reveal(A)@#r)
   & not(Ex #r. Reveal(B)@#r)"'''

def generate_lemmas(action_facts: list, roles: list = None) -> str:
    lemmas = []

    commit_roles = set()
    running_roles = set()
    has_secret = False

    for af in action_facts:
        if af.startswith("Commit_") or af.startswith("Commit"):
            suffix = af.replace("Commit_", "").replace("Commit", "")
            if suffix:
                commit_roles.add(suffix)
        if af.startswith("Running_") or af.startswith("Running"):
            suffix = af.replace("Running_", "").replace("Running", "")
            if suffix:
                running_roles.add(suffix)
        if af == "Secret" or af.startswith("Secret"):
            has_secret = True

    if not commit_roles and roles and len(roles) >= 2:
        commit_roles = set(roles[:2])
        running_roles = set(roles[:2])

    role_list = sorted(commit_roles | running_roles)

    if has_secret:
        lemmas.append(secrecy_lemma())

    for i, role in enumerate(role_list):
        peer_candidates = [r for r in role_list if r != role]
        peer = peer_candidates[0] if peer_candidates else role
        lemmas.append(agreement_lemma(role, peer))
        lemmas.append(inj_agreement_lemma(role, peer))

    if role_list:
        lemmas.append(executability_lemma(role_list[0]))

    return "\n\n".join(lemmas)

_REVEAL_LTK = '''rule Reveal_ltk:
    [ !Ltk($A, ltk) ]
  --[ Reveal($A) ]->
    [ Out(ltk) ]'''

_REVEAL_LONGTERM = '''rule Reveal_Longterm_Key:
    [ !LongtermKey(~sk, $A) ]
  --[ Compromise($A) ]->
    [ Out(~sk) ]'''

def generate_adversary(content: str) -> str:
    if re.search(r'!LongtermKey\(', content):
        return _REVEAL_LONGTERM
    if re.search(r'!Ltk\(', content):
        return _REVEAL_LTK

    if re.search(r'\bpk\s*\(', content):
        return '''rule Reveal_ltk:
    [ !Ltk($A, ltk) ]
  --[ Reveal($A) ]->
    [ Out(ltk) ]'''

    return '''rule Reveal_ltk:
    [ !Ltk($A, ltk) ]
  --[ Reveal($A) ]->
    [ Out(ltk) ]'''

_EQUALITY = '''restriction Equality:
  "All #i t1 t2. Eq(t1,t2)@i ==> t1 = t2"'''

_SINGLE_KEY = '''restriction singlelongtermkeyperuser:
  "All A #i #j. KeyGen(A)@i & KeyGen(A)@j ==> #i = #j"'''

_ONLY_ONCE = '''restriction OnlyOnce:
  "All x #i #j. OnlyOnce(x)@i & OnlyOnce(x)@j ==> #i = #j"'''

_INEQUALITY = '''restriction inequality:
  "not (Ex x #i. Neq(x,x)@i)"'''

ALL_RESTRICTIONS = {
    "Equality": _EQUALITY,
    "singlelongtermkeyperuser": _SINGLE_KEY,
    "OnlyOnce": _ONLY_ONCE,
    "inequality": _INEQUALITY,
}

def generate_restrictions(case_restrictions: list, content: str) -> str:
    restrictions = []

    for name in case_restrictions:
        if name in ALL_RESTRICTIONS:
            template = ALL_RESTRICTIONS[name]
            restrictions.append(template)

    if 'Eq(' in content and "Equality" not in case_restrictions:
        restrictions.append(_EQUALITY)

    return "\n\n".join(restrictions)
