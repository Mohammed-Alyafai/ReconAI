"""Conservative English claim guards for an assessment that never proves compromise.

This supplements structured grounding; it is not a semantic truth verifier.
Only local, explicit negation/uncertainty qualifies a matched affirmative clause.
A generic disclaimer elsewhere in a paragraph cannot authorize that clause.
"""
import re
import unicodedata

RULES_VERSION = "ai-validation-3"
ERROR = "Narrative must not assert observed compromise or successful exploitation"

_ACTOR = r"(?:(?:an?|the)\s+)?(?:attackers?|intruders?|adversar(?:y|ies)|threat actors?|malicious actors?|unauthori[sz]ed users?|they)"
_ADV = r"(?:(?:already|currently|now|successfully|definitely|actually|fully|not only)\s+){0,3}"
_ACCESS = r"(?:(?:full|complete|administrative|administrator|root|remote|unauthori[sz]ed)\s+){0,2}(?:control|access|a foothold)"
_TARGET = r"(?:(?:the|this|that|an?|your)\s+)?(?:target|host|server|system|network|endpoint|account|application|service|asset|saved_reference)"
_PATTERNS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    (rf"\b{_ACTOR}\s+{_ADV}(?:(?:controls?|controlled|owns?|owned)\s+{_TARGET}|compromised|breached|exploited|penetrated|accessed|"
    rf"(?:has|have|had)\s+{_ADV}(?:(?:gained|obtained|established|achieved|secured)\s+)?{_ACCESS}|"
    rf"(?:gained|obtained|established|achieved|secured)\s+{_ACCESS}|(?:took|taken)\s+over|executed\s+(?:arbitrary|remote)\s+code)\b"),
    (rf"\b{_TARGET}\s+(?:is|are|was|were|has been|have been)\s+{_ADV}(?:"
    r"under\s+(?:(?:full|complete)\s+)?(?:attacker|intruder|adversary)\s+control|"
    r"(?:owned|controlled)\s+by\s+(?:(?:an?|the)\s+)?(?:attacker|intruder|adversary)|taken over)\b"),
    (r"\b(?:exploitation|an? exploit|remote code execution|root access|administrator access)\s+"
    rf"(?:(?:has|have)\s+)?{_ADV}(?:succeeded|occurred|worked|was achieved|is confirmed|was confirmed|has been confirmed)\b"),
    (r"\b(?:(?:the|this|that|a)\s+)?(?:vulnerability|flaw|issue|saved_reference)\s+"
    rf"(?:is|was)\s+{_ADV}(?:(?:directly|remotely|readily)\s+)?exploitable\b"),
    (r"\b(?:scan|evidence|findings|assessment|results)\s+(?:confirms?|proves?|demonstrates?|establishes?)\s+"
    r"(?:(?:successful|actual|confirmed)\s+)?(?:exploitation|compromise|a breach|remote code execution)\b"),
    (r"\b(?:path|route)\s+(?:grants?|gives?|provides?)\s+(?:(?:an?|the)\s+attacker\s+)?"
    rf"{_ACCESS}\b"),
))
# Neither a preceding 'potential' label nor a trailing disclaimer is sufficient.
_BOUNDARY = re.compile(r"[.;:!?,]|—|\b(?:but|however|yet|although|and|or)\b", re.IGNORECASE)
_QUALIFIER = re.compile(
    r"(?:(?:there is\s+)?(?:no|insufficient)\s+(?:saved\s+)?evidence\s+"
    r"(?:(?:shows|indicates|confirms|establishes|demonstrates)\s+)?(?:that\s+)?|"
    r"it is (?:unknown|unclear|unverified|unconfirmed|not established) whether\s+|"
    r"(?:if|could|may|might|would)\s+)", re.IGNORECASE)


def normalized(text):
    text = unicodedata.normalize("NFKC", text)
    text = "".join(char for char in text if unicodedata.category(char) != "Cf")
    text = re.sub(r"\{\{[^{}]+\}\}", "saved_reference", text)
    text = re.sub(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", "saved_reference", text, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", text).strip()


def validate(text):
    value = normalized(text)
    for pattern in _PATTERNS:
        for match in pattern.finditer(value):
            prefix = _BOUNDARY.split(value[:match.start()])[-1].strip() + " "
            if _QUALIFIER.fullmatch(prefix):
                continue
            if prefix.casefold() == "no " and match.group().casefold().startswith("evidence "):
                continue
            raise ValueError(ERROR)
