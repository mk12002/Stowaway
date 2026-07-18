"""R2 — Dependency confusion.

With user-supplied internal namespace patterns (--internal-prefix), any
matching dependency that would resolve from a public registry is a
high-confidence finding. Without configuration, internal-*looking* names are
flagged at LOW confidence only. Mixed-registry lockfiles (same scope resolving
partly private, partly public) are flagged as a tamper-adjacent signal.
"""

from __future__ import annotations

import re
from collections import defaultdict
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
        "id": "R2",
        "name": "Dependency confusion",
        "description": (
            "A dependency matching an internal namespace would resolve from "
            "the public registry (HIGH confidence with --internal-prefix; "
            "LOW-confidence heuristic otherwise), or a lockfile mixes private "
            "and public registries within one scope."
        ),
        "fp_note": (
            "Companies legitimately publish public packages under a brand "
            "prefix, and legitimate private mirrors exist. Explicit prefixes "
            "are the reliable signal; heuristic matches are LOW confidence "
            "by design."
        ),
    },
]

_INTERNAL_HINT_RE = re.compile(
    r"(^|[-_.])(corp|corporate|internal|private|intranet|inhouse)([-_.]|$)"
)

_PUBLIC_REGISTRY_HOSTS = {
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "proxy.golang.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
}


def _is_public_registry(url: str) -> bool | None:
    """True/False for a parseable URL, None when unknown/absent."""
    if not url:
        return None
    host = urlparse(url).hostname or ""
    if not host:
        return None
    return host.lower() in _PUBLIC_REGISTRY_HOSTS


def run(ctx: ScanContext, corpus: Corpus) -> list[Finding]:
    findings: list[Finding] = []
    locked_by_name = {lp.ref.normalized: lp for lp in ctx.locked}

    for dep in ctx.declared:
        lower = dep.name.lower()
        locked = locked_by_name.get(dep.normalized)
        resolves_public = _is_public_registry(locked.registry_url) if locked else None

        matched_prefix = next(
            (p for p in corpus.internal_prefixes if lower.startswith(p)), None
        )
        if matched_prefix:
            if resolves_public is False:
                continue  # resolves from a private registry: configured correctly
            findings.append(
                Finding(
                    rule_id="R2",
                    package=dep,
                    evidence=Evidence(
                        file_path=dep.declared_in,
                        line=0,
                        snippet=f"{dep.name} {dep.version}".strip(),
                    ),
                    confidence=Confidence.HIGH,
                    severity=Severity.HIGH,
                    message=(
                        f"'{dep.name}' matches your internal namespace "
                        f"'{matched_prefix}*' but "
                        + (
                            "resolves from a public registry"
                            if resolves_public
                            else "is not pinned to a private registry in any lockfile"
                        )
                        + " — dependency-confusion exposure"
                    ),
                    remediation=(
                        "Ensure this name is claimed/blocked on the public "
                        "registry and that your resolver is scoped to the "
                        "private registry for this namespace (e.g. npm scoped "
                        "registry config, pip --index-url with hash pinning)."
                    ),
                )
            )
        elif _INTERNAL_HINT_RE.search(lower) and not corpus.is_known(dep.name, ctx.ecosystem):
            findings.append(
                Finding(
                    rule_id="R2",
                    package=dep,
                    evidence=Evidence(
                        file_path=dep.declared_in,
                        line=0,
                        snippet=f"{dep.name} {dep.version}".strip(),
                    ),
                    confidence=Confidence.LOW,
                    severity=Severity.LOW,
                    message=(
                        f"'{dep.name}' looks internal (name contains an "
                        "internal/corp marker) but no --internal-prefix is "
                        "configured; if this is a private package, it may be "
                        "exposed to dependency confusion"
                    ),
                    remediation=(
                        "If this package is internal, re-run with "
                        f"--internal-prefix {dep.name.split('-')[0]}- and pin "
                        "a private registry. If it is a genuine public "
                        "package, no action is needed."
                    ),
                )
            )

    # Mixed-registry lockfile: one scope/namespace resolving from more than
    # one registry host.
    by_scope: dict[str, set[str]] = defaultdict(set)
    scope_examples: dict[str, list] = defaultdict(list)
    for lp in ctx.locked:
        host = urlparse(lp.registry_url).hostname if lp.registry_url else None
        if not host:
            continue
        name = lp.ref.name
        scope = name.split("/")[0] if name.startswith("@") else ""
        if not scope:
            continue
        by_scope[scope].add(host.lower())
        scope_examples[scope].append(lp)
    for scope in sorted(by_scope):
        hosts = by_scope[scope]
        if len(hosts) > 1:
            example = scope_examples[scope][0]
            findings.append(
                Finding(
                    rule_id="R2",
                    package=example.ref,
                    evidence=Evidence(
                        file_path=example.lockfile_path,
                        line=example.line,
                        snippet=f"scope {scope} resolves from: {', '.join(sorted(hosts))}",
                    ),
                    confidence=Confidence.MEDIUM,
                    severity=Severity.MEDIUM,
                    message=(
                        f"packages in scope '{scope}' resolve from multiple "
                        f"registries ({', '.join(sorted(hosts))}); split "
                        "resolution within one scope is the dependency-"
                        "confusion attack surface"
                    ),
                    remediation=(
                        f"Pin the whole '{scope}' scope to a single registry "
                        "in your package-manager configuration."
                    ),
                )
            )
    return findings
