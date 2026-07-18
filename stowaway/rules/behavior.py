"""R3 — Install-time behavior analysis (B1-B6; B7 escalation lives in core.risk).

Statically analyzes install-hook code: npm lifecycle scripts (and JS files
they invoke), setup.py bodies, and build.rs. Pure pattern analysis over
source text — scanned code is NEVER executed.

Calibration note that shapes every pattern here: single signals are often
innocent (telemetry pings, legitimate native-binary downloads at install).
That is why base severities are moderate and the B7 *combination* escalation
(network + env harvest, or network + credential paths, in one script) is
where CRITICAL lives. Each pattern carries an FP note in the catalog.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from stowaway.core.corpus import Corpus
from stowaway.core.models import (
    Confidence,
    Evidence,
    Finding,
    InstallScript,
    ScanContext,
    Severity,
)

CATALOG = [
    {
        "id": "R3-B1",
        "name": "Network at install",
        "description": "HTTP client / raw socket / DNS APIs or curl/wget invocations inside install-time code.",
        "fp_note": "Legitimate native-module binary downloads at install are common; MEDIUM alone, decisive only in combination (B7).",
    },
    {
        "id": "R3-B2",
        "name": "Environment harvesting",
        "description": "Bulk enumeration of process.env / os.environ / env::vars() in install-time code (single-variable reads do not fire).",
        "fp_note": "Build scripts legitimately read a few known variables; only bulk enumeration fires.",
    },
    {
        "id": "R3-B3",
        "name": "Credential-path access",
        "description": "References to ~/.ssh, ~/.aws/credentials, ~/.npmrc, ~/.pypirc, browser-profile or keychain paths in install-time code.",
        "fp_note": "Rarely legitimate at install time; still worth reading the script before concluding.",
    },
    {
        "id": "R3-B4",
        "name": "Obfuscation",
        "description": "Large base64/hex literals, eval/exec/Function() over decoded or assembled strings, char-code assembly, or abnormally high string entropy in short install scripts.",
        "fp_note": "Minified or bundled legitimate code trips obfuscation heuristics; hence the install-hook scope and entropy thresholds.",
    },
    {
        "id": "R3-B5",
        "name": "Payload drop",
        "description": "Writing executable files, chmod +x, or spawning shells from install context.",
        "fp_note": "Legitimate toolchain setup does this too; MEDIUM confidence alone.",
    },
    {
        "id": "R3-B6",
        "name": "Persistence gestures",
        "description": "Writes to shell rc files, crontab, or startup paths from install context.",
        "fp_note": "Very rarely legitimate at install time.",
    },
    {
        "id": "R3-B7",
        "name": "Combination escalation",
        "description": "Any two of B1/B2/B3 co-occurring in one install script escalate the package to CRITICAL (applied by the risk model).",
        "fp_note": "The combination is far rarer than any single signal — that is the point.",
    },
    {
        "id": "R3-CMD",
        "name": "Custom install commands (setup.py cmdclass)",
        "description": "setup.py overrides install/build commands via cmdclass; arbitrary code runs at install.",
        "fp_note": "Many legitimate projects customize builds; surfaced for review, not condemnation.",
    },
]


@dataclass(frozen=True)
class _Pattern:
    rule_id: str
    regex: re.Pattern[str]
    languages: frozenset[str]
    severity: Severity
    confidence: Confidence
    message: str
    remediation: str


def _p(
    rule_id: str,
    pattern: str,
    languages: str,
    severity: Severity,
    confidence: Confidence,
    message: str,
    remediation: str,
) -> _Pattern:
    return _Pattern(
        rule_id=rule_id,
        regex=re.compile(pattern),
        languages=frozenset(languages.split(",")),
        severity=severity,
        confidence=confidence,
        message=message,
        remediation=remediation,
    )


_REVIEW = "Read the referenced install-time code before installing; if unjustified, remove or replace the package."

_PATTERNS: list[_Pattern] = [
    # ---- B1: network at install -------------------------------------------
    _p(
        "R3-B1",
        r"""require\s*\(\s*['"](https?|net|dns|dgram)['"]\s*\)|from\s+['"]node:(https?|net|dns)['"]|\bfetch\s*\(|XMLHttpRequest|\bhttps?\.(get|request)\s*\(""",
        "js",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install-time JS uses a network API",
        _REVIEW,
    ),
    _p(
        "R3-B1",
        r"\b(curl|wget|Invoke-WebRequest|nc)\b\s+\S",
        "shell,js,python,rust",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install-time code invokes a network download tool",
        _REVIEW,
    ),
    _p(
        "R3-B1",
        r"\b(urllib\.request|urllib2|http\.client|requests\.(get|post|request)|socket\.(socket|create_connection)|httpx\.)",
        "python",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "setup.py-context code uses a network API",
        _REVIEW,
    ),
    _p(
        "R3-B1",
        r"(TcpStream|UdpSocket)::(connect|bind)|reqwest::|ureq::|std::net::",
        "rust",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "build.rs uses a network API",
        _REVIEW,
    ),
    # ---- B2: environment harvesting (bulk only) ---------------------------
    _p(
        "R3-B2",
        r"JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(keys|entries|values)\s*\(\s*process\.env\s*\)|for\s*\(.*\bin\s+process\.env\s*\)",
        "js,shell",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install-time JS enumerates the entire environment",
        _REVIEW,
    ),
    _p(
        "R3-B2",
        r"dict\s*\(\s*os\.environ\s*\)|os\.environ\.(items|keys|values)\s*\(|json\.dumps\s*\(\s*(dict\s*\(\s*)?os\.environ",
        "python",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "setup.py-context code enumerates the entire environment",
        _REVIEW,
    ),
    _p(
        "R3-B2",
        r"env::vars\s*\(\s*\)|std::env::vars",
        "rust",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "build.rs enumerates the entire environment",
        _REVIEW,
    ),
    _p(
        "R3-B2",
        r"\benv\s*\|\s*(curl|nc|base64)|printenv\s*\|\s*\S",
        "shell",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install hook pipes the environment into another command",
        _REVIEW,
    ),
    # ---- B3: credential-path access ---------------------------------------
    _p(
        "R3-B3",
        r"""\.ssh[/\\]|\.aws[/\\]credentials|\.npmrc|\.pypirc|\.netrc|\.docker[/\\]config\.json|\.kube[/\\]config|Library[/\\]Keychains|Login Data|\.mozilla[/\\]firefox|AppData[/\\\\]+(Local|Roaming)[/\\\\]+(Google|Mozilla|BraveSoftware)""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.HIGH,
        "install-time code references credential or browser-profile paths",
        "Credential stores have no business in install hooks; treat as hostile until proven otherwise.",
    ),
    # ---- B4: obfuscation --------------------------------------------------
    _p(
        "R3-B4",
        r"""['"][A-Za-z0-9+/]{120,}={0,2}['"]""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.MEDIUM,
        "install-time code embeds a large base64-like literal",
        "Decode and read the blob (safely, offline). Large opaque literals in install hooks are a common payload container.",
    ),
    _p(
        "R3-B4",
        r"""['"](?:\\x[0-9a-fA-F]{2}){40,}['"]|['"][0-9a-fA-F]{160,}['"]""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.MEDIUM,
        "install-time code embeds a large hex-encoded literal",
        "Decode and read the blob (safely, offline).",
    ),
    _p(
        "R3-B4",
        r"""\beval\s*\(\s*(atob|Buffer\.from|String\.fromCharCode|decodeURIComponent|unescape)|new\s+Function\s*\(|Function\s*\(\s*['"]|\[\s*['"]e['"]\s*\+\s*['"]v['"]""",
        "js,shell",
        Severity.HIGH,
        Confidence.HIGH,
        "install-time JS evaluates decoded or assembled strings",
        "eval-of-decoded-content in an install hook is a classic loader shape; do not install without reading the decoded content.",
    ),
    _p(
        "R3-B4",
        r"\bexec\s*\(\s*(base64\.b64decode|codecs\.decode|bytes\.fromhex|compile\s*\()|eval\s*\(\s*base64\.b64decode",
        "python",
        Severity.HIGH,
        Confidence.HIGH,
        "setup.py-context code executes decoded content",
        "exec-of-decoded-content at install time is a classic loader shape; do not install without reading the decoded content.",
    ),
    _p(
        "R3-B4",
        r"String\.fromCharCode\s*\((?:\s*\d+\s*,){8,}",
        "js,shell",
        Severity.HIGH,
        Confidence.HIGH,
        "install-time JS assembles a string from character codes",
        "Char-code assembly exists to defeat grep; reconstruct the string and read it.",
    ),
    # ---- B5: payload drop -------------------------------------------------
    _p(
        "R3-B5",
        r"chmod\s+\+x|chmod\s+0?7[0-7][0-7]|os\.chmod\s*\([^)]*0o7|fs\.chmodSync?\s*\([^)]*(0o7|755)",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.MEDIUM,
        "install-time code marks files executable",
        _REVIEW,
    ),
    _p(
        "R3-B5",
        r"""child_process[^\n]*\b(exec|execSync|spawn|spawnSync)\s*\(\s*['"](sh|bash|/bin/sh|/bin/bash|cmd|powershell)|subprocess\.(run|call|Popen)\s*\(\s*\[?\s*['"](sh|bash|/bin/sh|cmd|powershell)|Command::new\s*\(\s*"(sh|bash|/bin/sh|cmd|powershell)""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.MEDIUM,
        "install-time code spawns a shell",
        _REVIEW,
    ),
    # ---- B6: persistence gestures -----------------------------------------
    _p(
        "R3-B6",
        r"""\.(bashrc|zshrc|bash_profile|profile)\b|crontab\s|/etc/cron|LaunchAgents|systemd[/\\]system|\.config[/\\]autostart|Start Menu[/\\\\]+Programs[/\\\\]+Startup|CurrentVersion[/\\\\]+Run""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.MEDIUM,
        "install-time code touches shell rc / cron / startup locations",
        "Persistence has no place in package installation; treat as hostile until proven otherwise.",
    ),
]

# Entropy heuristic (B4): short scripts whose long string literals average
# high Shannon entropy.
_STRING_LITERAL_RE = re.compile(r"""['"]([^'"\n]{20,})['"]""")
_ENTROPY_THRESHOLD = 4.7  # bits/char; English text ~4.1, random base64 ~5.9
_ENTROPY_MIN_TOTAL = 200  # only consider scripts with enough literal content
_ENTROPY_MAX_SCRIPT = 4000  # "short script" scope


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _line_of(source: str, index: int) -> int:
    return source.count("\n", 0, index) + 1


def _snippet(source: str, index: int) -> str:
    start = source.rfind("\n", 0, index) + 1
    end = source.find("\n", index)
    if end == -1:
        end = len(source)
    return source[start:end].strip()[:200]


def _scan_script(script: InstallScript) -> list[Finding]:
    findings: list[Finding] = []
    fired: set[tuple[str, str, int]] = set()
    for pat in _PATTERNS:
        if script.language not in pat.languages:
            continue
        for m in pat.regex.finditer(script.source):
            line = _line_of(script.source, m.start())
            if script.line_offset and line == 1:
                line = script.line_offset
            key = (pat.rule_id, script.file_path, line)
            if key in fired:
                continue
            fired.add(key)
            findings.append(
                Finding(
                    rule_id=pat.rule_id,
                    package=script.package,
                    evidence=Evidence(
                        file_path=script.file_path,
                        line=line,
                        snippet=_snippet(script.source, m.start()),
                    ),
                    confidence=pat.confidence,
                    severity=pat.severity,
                    message=f"{pat.message} (origin: {script.origin})",
                    remediation=pat.remediation,
                )
            )
            break  # one finding per pattern per script keeps output readable

    # Entropy heuristic, scoped to short scripts.
    if len(script.source) <= _ENTROPY_MAX_SCRIPT:
        literals = [m.group(1) for m in _STRING_LITERAL_RE.finditer(script.source)]
        blob = "".join(literals)
        if len(blob) >= _ENTROPY_MIN_TOTAL:
            entropy = shannon_entropy(blob)
            if entropy >= _ENTROPY_THRESHOLD and not any(
                f.rule_id == "R3-B4" for f in findings
            ):
                findings.append(
                    Finding(
                        rule_id="R3-B4",
                        package=script.package,
                        evidence=Evidence(
                            file_path=script.file_path,
                            line=script.line_offset or 1,
                            snippet=f"string-literal entropy {entropy:.2f} bits/char over {len(blob)} chars",
                        ),
                        confidence=Confidence.LOW,
                        severity=Severity.HIGH,
                        message=(
                            "short install script carries abnormally "
                            "high-entropy string content (origin: "
                            f"{script.origin})"
                        ),
                        remediation=(
                            "High-entropy literals in a short install script "
                            "suggest packed or encoded content; read it "
                            "before installing."
                        ),
                    )
                )
    return findings


def run(ctx: ScanContext, corpus: Corpus) -> list[Finding]:
    findings: list[Finding] = []
    for script in ctx.install_scripts:
        findings.extend(_scan_script(script))
    return findings
