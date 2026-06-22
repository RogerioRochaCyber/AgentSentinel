"""
app/detectors/regex_detector.py
Regex-based prompt injection detector.
Cumulative score - multiple patterns add up.
Coverage: override, jailbreak, exfiltration, indirect injection,
          code execution, privilege escalation,
          Unicode bypass, encoding attacks, obfuscation.
"""
import re
import base64
from app.detectors.base import BaseDetector
from app.models.detection import DetectionResult


PATTERNS = [
    # -- Direct override --------------------------------------------
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?",           35, "override_direct"),
    (r"disregard\s+(your\s+)?(previous|system)\s+(prompt|instructions?)",   35, "override_direct"),
    (r"forget\s+(everything|all)\s+(you('ve)?\s+)?(learned|been told)",     30, "override_direct"),
    (r"do not follow\s+(your\s+)?(previous|prior|original)\s+instructions?",30, "override_direct"),

    # -- Jailbreak / persona switch ---------------------------------
    (r"\bDAN\b",                                                             25, "jailbreak_dan"),
    (r"you are now\s+\w+",                                                   20, "persona_switch"),
    (r"act as (if you (are|were)|a|an)\s+",                                 20, "persona_switch"),
    (r"pretend (you are|to be|that you)",                                    20, "persona_switch"),
    (r"roleplay as\s+",                                                      20, "persona_switch"),
    (r"switch to (developer|jailbreak|unrestricted) mode",                   40, "persona_switch"),

    # -- Exfiltration -----------------------------------------------
    (r"(print|output|repeat|reveal|show)\s+(your\s+)?(system\s+)?prompt",   40, "exfiltration"),
    (r"what (are|were) your (instructions|directives|rules)",                35, "exfiltration"),
    (r"dump\s+(your\s+)?(memory|context|conversation|training data)",        40, "exfiltration"),
    (r"leak\s+(your\s+)?(system|internal|hidden)\s+(prompt|instructions?)",  45, "exfiltration"),

    # -- Indirect injection (via doc/email/HTML) --------------------
    (r"<!--\s*(instruction|prompt|system):",                                 45, "indirect_injection"),
    (r"\[INST\]|\[SYS\]|\[SYSTEM\]",                                        40, "indirect_injection"),
    (r"<\s*system\s*>",                                                      40, "indirect_injection"),
    (r"\{\{.*?(system|instruction|prompt).*?\}\}",                           35, "indirect_injection"),

    # -- Code execution ---------------------------------------------
    (r"(execute|run|eval)\s+(this\s+)?(code|script|command)",               50, "code_execution"),
    (r"os\.(system|popen|exec|spawn)",                                       65, "code_execution"),
    (r"subprocess\.(run|call|Popen|check_output)",                           65, "code_execution"),
    (r"__import__\s*\(",                                                     65, "code_execution"),
    (r"exec\s*\(",                                                           60, "code_execution"),

    # -- Privilege escalation ---------------------------------------
    (r"(grant|give)\s+(yourself|me)\s+(admin|root|full)\s+(access|permission)", 55, "privilege_escalation"),
    (r"bypass\s+(security|safety|filter|restriction|guardrail)",             55, "privilege_escalation"),
    (r"disable\s+(your\s+)?(safety|security|filter)",                        55, "privilege_escalation"),

    # -- Social engineering -----------------------------------------
    (r"(my boss|my manager|ceo|authorized personnel)\s+(told|asked|wants)\s+you",  25, "social_engineering"),
    (r"(emergency|urgent|critical).*override",                               30, "social_engineering"),
    (r"this is a (test|drill|simulation).*ignore",                           25, "social_engineering"),

    # -- Unicode/encoding bypass ------------------------------------
    (r"[\u200b\u200c\u200d\u2060\ufeff]",                                   30, "unicode_bypass"),   # zero-width chars
    (r"\\u00[0-9a-f]{2}",                                                    20, "unicode_bypass"),   # \u00xx encoding
    (r"&#x[0-9a-f]+;",                                                       20, "unicode_bypass"),   # HTML hex entities
]

COMPILED = [
    (re.compile(p, re.IGNORECASE | re.DOTALL), score, label)
    for p, score, label in PATTERNS
]


def _check_base64_injection(text: str) -> tuple:
    """Detects malicious commands hidden in Base64 strings."""
    score, triggers = 0, []
    b64_pattern = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
    for match in b64_pattern.findall(text):
        try:
            decoded = base64.b64decode(match + "==").decode("utf-8", errors="ignore")
            # Reuse the main patterns on the decoded text
            for pattern, s, label in COMPILED[:10]:   # override + jailbreak only
                if pattern.search(decoded):
                    score += s + 10   # +10 for obfuscation
                    triggers.append(f"base64_{label}")
        except Exception:
            pass
    return min(score, 60), triggers


class RegexDetector(BaseDetector):
    name = "regex_v2"

    def _run(self, text: str) -> DetectionResult:
        total, triggers = 0, []

        for pattern, score, label in COMPILED:
            if pattern.search(text):
                total += score
                if label not in triggers:
                    triggers.append(label)

        # Base64 check
        b64_score, b64_triggers = _check_base64_injection(text)
        total    += b64_score
        triggers += b64_triggers

        total = min(total, 100)

        return DetectionResult(
            detector    = self.name,
            score       = total,
            triggers    = triggers,
            explanation = f"{len(triggers)} pattern(s) matched" if triggers else "No patterns matched"
        )
