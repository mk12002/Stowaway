# Stowaway vs. the landscape

How Stowaway relates to existing supply-chain security tools and to the
academic literature on typosquatting and malicious-package detection. This is
positioning, not marketing — where other tools are stronger, that is stated.

## The category

Traditional **SCA / CVE scanners** (Dependabot, `npm audit`, `pip-audit`,
Trivy, Grype, Snyk) answer *"does this dependency have a **known** published
vulnerability?"* They match your dependency versions against advisory
databases. That is necessary and it is **not** what Stowaway does.

Supply-chain **attacks** increasingly use malicious packages that have **no
CVE** — they rely on typosquatting, dependency confusion, or compromised
maintainer accounts, and the malicious behavior often runs at *install* time,
before any code is imported. Detecting those requires looking at *names*,
*resolution*, and *install-time behavior*, not a CVE feed. That is Stowaway's
category, shared with tools like GuardDog, OSSGadget, Packj, and bespoke
typosquatting detectors.

## Feature comparison

| Capability | Stowaway | GuardDog | OSSGadget | Packj | `npm audit` / SCA |
|---|:--:|:--:|:--:|:--:|:--:|
| Typosquatting (edit distance) | ✅ | ✅ | ➖ | ✅ | ❌ |
| Typosquatting (structural: affix / reorder / pluralize / delimiter) | ✅ | ➖ | ❌ | ➖ | ❌ |
| Dependency confusion (internal-prefix + mixed-registry) | ✅ | ➖ | ❌ | ➖ | ❌ |
| Install-hook behavioral analysis | ✅ | ✅ | ✅ | ✅ | ❌ |
| **Combination escalation** (network+env → CRITICAL) | ✅ | ➖ | ❌ | ➖ | ❌ |
| Decoded-payload magic-byte detection | ✅ | ✅ | ✅ | ✅ | ❌ |
| Lockfile integrity (drift / hash downgrade / registry swap) | ✅ | ❌ | ❌ | ➖ | ➖ |
| Fully offline (no registry API needed) | ✅ | ❌ | ✅ | ❌ | ❌ |
| Deterministic, byte-identical output | ✅ | ❌ | ❌ | ❌ | ❌ |
| Confidence marks on every finding | ✅ | ➖ | ❌ | ➖ | n/a |
| SARIF output + CI gate + baseline suppression | ✅ | ➖ | ➖ | ❌ | ➖ |
| Zero runtime dependencies | ✅ | ❌ | ❌ | ❌ | n/a |
| Registry metadata (age, maintainer, downloads) | ❌ | ✅ | ➖ | ✅ | ➖ |
| Dynamic / sandbox execution trace | ❌ | ❌ | ➖ | ✅ | ❌ |
| Semgrep taint-based dataflow | ❌ | ✅ | ❌ | ➖ | ❌ |

✅ first-class · ➖ partial / possible · ❌ not supported. Competitor columns
reflect published capabilities at the time of writing and may change.

## Where Stowaway is deliberately different

**Offline-first.** GuardDog, Packj, and every SCA tool query registry or
advisory APIs. Stowaway performs **zero network I/O at scan time** — the
popularity corpus ships as static, versioned data. This makes it usable in
air-gapped CI, gives byte-deterministic output for diffable pipelines, and
removes the scanner itself as a data-egress concern. The cost is honest and
documented: the registry-metadata signals those tools use (package age,
maintainer changes, download counts) are **out of scope**. Stowaway
complements them rather than replacing them.

**Calibration as a product feature.** The research is blunt about this: naive
typosquatting detection has false-positive rates as high as ~75%
([TypoSmart, arXiv:2502.20528](https://arxiv.org/html/2502.20528v1)), and a
scanner that cries wolf gets uninstalled. Stowaway encodes the two mechanisms
the literature converges on:

- **The "popularity gap."** SpellBound/TypoGard flag a candidate only when it
  is far less popular than the name it resembles. Offline, Stowaway's analogue
  is: the suspect must **not itself be corpus-known** — two popular packages
  that happen to look alike never fire.
- **Combination over single signals.** A single install-time network call is
  usually benign (a native module downloading a binary). Stowaway keeps single
  behavioral signals at MEDIUM and reserves CRITICAL for *combinations*
  (network + environment harvesting in one script), where the false-positive
  rate collapses. Every finding also carries an explicit confidence mark, and
  low-confidence findings say "verify", not "block".

**Zero dependencies.** A security tool's own dependency tree is an attack
surface. Stowaway is standard-library-only; GuardDog (Semgrep, requests),
Packj, and OSSGadget all carry substantial trees.

## Grounding in the literature

- **Typosquatting taxonomy.** R1's transformation set — single-character
  Damerau-Levenshtein edits, keyboard adjacency, homoglyphs, transpositions,
  plus the structural transformations prefix/suffix augmentation, token
  reordering, pluralization, and delimiter changes — follows the categories
  enumerated in *SpellBound / TypoGard*
  ([arXiv:2003.03471](https://arxiv.org/abs/2003.03471)) and *TypoSmart*
  ([arXiv:2502.20528](https://arxiv.org/html/2502.20528v1)). The finding that
  a Damerau-Levenshtein distance ≤ 2 covers the large majority of historical
  typosquats directly informs R1's length-scaled distance thresholds.
- **Behavioral / payload detection.** R3's decoded-payload magic-byte check
  (base64/hex literals that unpack to an ELF/PE/archive header) mirrors the
  encoded-payload detection in **GuardDog** and **OSSGadget**
  ([OpenSSF, 2025](https://openssf.org/blog/2025/03/28/guarddog-strengthening-open-source-security-against-supply-chain-attacks/)).
  Where those tools use Semgrep taint analysis (higher precision, heavier
  dependency), Stowaway uses conservative regex patterns plus combination
  escalation to keep the dependency footprint at zero — an explicit trade-off.

## When to use what

- **Use an SCA/CVE scanner** (Dependabot, `pip-audit`, Trivy) for known
  vulnerabilities in the versions you depend on. Stowaway does not do this.
- **Use GuardDog or Packj** when you can reach the network and want
  registry-metadata signals or dynamic execution traces.
- **Use Stowaway** for an offline, deterministic, zero-dependency CI merge gate
  that catches typosquats, dependency confusion, install-hook malware, and
  lockfile tampering — the no-CVE attack classes — and runs the same in an
  air-gapped pipeline as on a laptop.

They are complementary layers, not substitutes.

## Sources

- [SpellBound: Defending Against Package Typosquatting (arXiv:2003.03471)](https://arxiv.org/abs/2003.03471)
- [TypoSmart: Low False-Positive Typosquatting Detection (arXiv:2502.20528)](https://arxiv.org/html/2502.20528v1)
- [GuardDog / OpenSSF write-up](https://openssf.org/blog/2025/03/28/guarddog-strengthening-open-source-security-against-supply-chain-attacks/)
- [Understanding NPM Malicious Package Detection: A Benchmark-Driven Empirical Analysis (arXiv:2603.27549)](https://arxiv.org/html/2603.27549v1)
- [awesome-software-supply-chain-security](https://github.com/bureado/awesome-software-supply-chain-security)
