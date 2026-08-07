"""R4 — Lockfile integrity: drift, integrity hashes, registry URLs."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from stowaway.core.corpus import Corpus
from stowaway.core.models import (
    Confidence,
    Evidence,
    Finding,
    ScanContext,
    Severity,
)

CATALOG = [
    {
        "id": "R4-DRIFT",
        "name": "Manifest/lockfile drift",
        "description": "Direct dependencies missing from the lockfile, or locked versions incompatible with the declared range (conservative major-version check).",
        "fp_note": "Workspace tooling and intentional overrides cause benign drift; treat as a review prompt.",
    },
    {
        "id": "R4-HASH",
        "name": "Integrity hash issues",
        "description": "Missing integrity fields where the lockfile format supports them, or algorithm downgrades (sha1 where sha512 is standard).",
        "fp_note": "Old lockfiles predate sha512 defaults; regenerate rather than panic.",
    },
    {
        "id": "R4-REGISTRY",
        "name": "Registry URL anomalies",
        "description": "Resolved URLs pointing at non-standard registries, http:// where https:// is standard, or IP-literal registry hosts.",
        "fp_note": "Legitimate private mirrors are common — surfaced, not condemned. Pair with drift before alarm.",
    },
]

_STANDARD_REGISTRY_HOSTS = {
    "npm": {"registry.npmjs.org", "registry.yarnpkg.com"},
    "pypi": {"pypi.org", "files.pythonhosted.org"},
    "go": {"proxy.golang.org", "sum.golang.org"},
    "cargo": {"crates.io", "static.crates.io", "index.crates.io"},
}
# Cargo.lock "source" strings: registry+https://github.com/rust-lang/crates.io-index
_CARGO_STANDARD_SOURCES = (
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
)

_IP_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_MAJOR_RE = re.compile(r"(\d+)")


def _major(version: str) -> int | None:
    m = _MAJOR_RE.search(version)
    return int(m.group(1)) if m else None


def run(ctx: ScanContext, corpus: Corpus) -> list[Finding]:
    findings: list[Finding] = []
    if not ctx.locked and not ctx.lockfile_paths:
        return findings

    locked_by_name: dict[str, list] = {}
    for lp in ctx.locked:
        locked_by_name.setdefault(lp.ref.normalized, []).append(lp)

    declared_names = {d.normalized for d in ctx.declared}

    # ---- drift: declared direct dep missing from the lockfile -------------
    if ctx.locked:
        for dep in ctx.declared:
            if dep.normalized not in locked_by_name:
                findings.append(
                    Finding(
                        rule_id="R4-DRIFT",
                        package=dep,
                        evidence=Evidence(
                            file_path=dep.declared_in,
                            line=0,
                            snippet=f"{dep.name} {dep.version}".strip(),
                        ),
                        confidence=Confidence.MEDIUM,
                        severity=Severity.MEDIUM,
                        message=(
                            f"'{dep.name}' is declared in the manifest but "
                            "absent from the lockfile — the lock does not "
                            "cover what will be installed"
                        ),
                        remediation="Regenerate the lockfile and commit it together with the manifest.",
                    )
                )

    for lp in ctx.locked:
        name = lp.ref.name
        eco = ctx.ecosystem

        # ---- drift: top-level locked package not declared ------------------
        if lp.depth <= 1 and eco in ("go",) and lp.ref.normalized not in declared_names:
            # go.sum legitimately includes transitive modules; only flag the
            # reverse direction (declared-but-missing) elsewhere. Skip here.
            pass

        # ---- drift: declared range vs locked version (conservative) --------
        declared = next((d for d in ctx.declared if d.normalized == lp.ref.normalized), None)
        if declared and declared.version and lp.ref.version:
            dmaj, lmaj = _major(declared.version), _major(lp.ref.version)
            range_is_major_bound = declared.version.strip().startswith(("^", "~", "=", "==")) or declared.version.strip()[0:1].isdigit()
            if (
                dmaj is not None
                and lmaj is not None
                and range_is_major_bound
                and dmaj != lmaj
            ):
                findings.append(
                    Finding(
                        rule_id="R4-DRIFT",
                        package=lp.ref,
                        evidence=Evidence(
                            file_path=lp.lockfile_path,
                            line=lp.line,
                            snippet=f"declared {declared.version!r} but locked {lp.ref.version!r}",
                        ),
                        confidence=Confidence.MEDIUM,
                        severity=Severity.MEDIUM,
                        message=(
                            f"'{name}' locked at {lp.ref.version} which is "
                            f"outside the declared range {declared.version} — "
                            "lockfile drift"
                        ),
                        remediation="Regenerate the lockfile; verify the locked version was not swapped.",
                    )
                )

        # ---- integrity hashes ---------------------------------------------
        if eco == "npm" and lp.registry_url and lp.ref.version:
            if not lp.integrity:
                findings.append(
                    Finding(
                        rule_id="R4-HASH",
                        package=lp.ref,
                        evidence=Evidence(
                            file_path=lp.lockfile_path,
                            line=lp.line,
                            snippet=f"{name}@{lp.ref.version}: no integrity field",
                        ),
                        confidence=Confidence.MEDIUM,
                        severity=Severity.MEDIUM,
                        message=f"lockfile entry for '{name}' has no integrity hash",
                        remediation="Regenerate the lockfile with a current npm to restore integrity pinning.",
                    )
                )
            elif lp.integrity.startswith("sha1-"):
                findings.append(
                    Finding(
                        rule_id="R4-HASH",
                        package=lp.ref,
                        evidence=Evidence(
                            file_path=lp.lockfile_path,
                            line=lp.line,
                            snippet=lp.integrity[:60],
                        ),
                        confidence=Confidence.MEDIUM,
                        severity=Severity.MEDIUM,
                        message=(
                            f"integrity hash for '{name}' uses sha1 where "
                            "sha512 is standard — algorithm downgrade"
                        ),
                        remediation="Regenerate the lockfile; sha1 pins are forgeable in principle and outdated in practice.",
                    )
                )
        if eco == "cargo" and lp.registry_url.startswith(("registry+", "sparse+")) and not lp.integrity:
            findings.append(
                Finding(
                    rule_id="R4-HASH",
                    package=lp.ref,
                    evidence=Evidence(
                        file_path=lp.lockfile_path,
                        line=lp.line,
                        snippet=f"{name} {lp.ref.version}: no checksum",
                    ),
                    confidence=Confidence.MEDIUM,
                    severity=Severity.MEDIUM,
                    message=f"Cargo.lock entry for '{name}' has no checksum",
                    remediation="Regenerate Cargo.lock; registry packages should always carry a checksum.",
                )
            )

        # ---- registry URLs -------------------------------------------------
        url = lp.registry_url
        if url and eco == "cargo":
            if not any(url.startswith(s) for s in _CARGO_STANDARD_SOURCES) and url:
                findings.append(
                    _registry_finding(
                        lp,
                        f"'{name}' resolves from non-standard source: {url}",
                        Severity.HIGH,
                        Confidence.MEDIUM,
                    )
                )
        elif url and url.startswith(("http://", "https://")):
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            standard = _STANDARD_REGISTRY_HOSTS.get(eco, set())
            if parsed.scheme == "http":
                findings.append(
                    _registry_finding(
                        lp,
                        f"'{name}' resolves over plaintext http: {url}",
                        Severity.HIGH,
                        Confidence.HIGH,
                    )
                )
            if host and _IP_HOST_RE.match(host):
                findings.append(
                    _registry_finding(
                        lp,
                        f"'{name}' resolves from an IP-literal host: {url}",
                        Severity.HIGH,
                        Confidence.HIGH,
                    )
                )
            elif host and host not in standard:
                findings.append(
                    _registry_finding(
                        lp,
                        f"'{name}' resolves from non-standard registry host '{host}'",
                        Severity.HIGH,
                        Confidence.MEDIUM,
                    )
                )

    # ---- go.sum: declared module missing ----------------------------------
    if ctx.ecosystem == "go" and ctx.locked:
        locked_names = {lp.ref.normalized for lp in ctx.locked}
        for dep in ctx.declared:
            if dep.normalized not in locked_names:
                # already covered by the generic drift check above
                continue
    return findings


def _registry_finding(lp, message: str, severity: Severity, confidence: Confidence) -> Finding:
    return Finding(
        rule_id="R4-REGISTRY",
        package=lp.ref,
        evidence=Evidence(
            file_path=lp.lockfile_path,
            line=lp.line,
            snippet=lp.registry_url[:200],
        ),
        confidence=confidence,
        severity=severity,
        message=message,
        remediation=(
            "If this is your private mirror, add it to your accepted "
            "configuration; otherwise regenerate the lockfile against the "
            "standard registry and diff the result."
        ),
    )
