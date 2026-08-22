# Emitters

The three emitters sit at the far bottom of the hourglass. Each is a **pure
function** `emit(report) -> str` over a finished, already-sorted `Report`. Because
`Report.finalize()` applies every stable sort once, **determinism is inherited by
construction** — no emitter has to sort anything, and the same scan produces
byte-identical output apart from the single `generated_at` timestamp.

## JSON — the canonical form

`json_emitter.emit(report)` is the machine-readable ground truth. Every finding
carries:

- `rule_id`, `severity`, `confidence`, `message`, `remediation`
- `package` (name, normalized, ecosystem, version, `declared_in`)
- `evidence` (`file_path`, `line`, inert `snippet`)
- a stable **`fingerprint`** (see below)

Plus the per-package `assessments`, the `project_score`, the `score_formula`
string, `ecosystems_scanned`, and any `warnings`.

## HTML — the human report

`html_emitter.emit(report)` is a **single self-contained file**: inline CSS,
**no external requests** of any kind (no CDN, no web fonts, no analytics), every
value HTML-escaped. A security lead can open it offline and read:

- an executive band (score, priority counts),
- a findings table with **confidence visibly marked**,
- a per-ecosystem breakdown,
- full findings with evidence and concrete remediation,
- a methodology + limitations footer.

The "no external requests" property is a security guarantee, not a nicety: a
report you hand to someone must not phone home.

## SARIF 2.1.0 — the CI-native form

`sarif_emitter.emit(report)` produces SARIF 2.1.0 for GitHub code scanning: one
`rule` per detection rule, `results` with `level`, physical locations, and
**`partialFingerprints`** for dedup across runs. Upload it with
`github/codeql-action/upload-sarif`.

## Fingerprints tie it together

Every finding has a stable, location-independent identity:

```
fingerprint = sha256(rule_id · ecosystem · normalized_name · file_path)[:16]
```

It deliberately **excludes the line number and the free-text message**, so
reformatting a manifest or rewording a message does not churn the fingerprint.
The same value powers two features:

- **Baseline suppression (VEX-lite)** — `core/baseline.py` matches accepted
  findings by fingerprint, so a reviewed finding stays suppressed even if the
  file is reformatted. A missing or malformed baseline **fails open** — it can
  never hide a *new* finding.
- **SARIF `partialFingerprints`** — GitHub uses it to recognize the same finding
  across scans.

---

Back to the **[architecture overview](overview.md)**, or on to the
**[threat model](../threat-model/typosquatting.md)**.
