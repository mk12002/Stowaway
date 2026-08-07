# Calibration — real-world false-positive results

A supply-chain scanner's fatal failure is crying wolf: one false CRITICAL on a
popular package and the team disables it. So the headline metric for Stowaway is
not "how much does it detect" but "how quiet is it on legitimate code."

## Method

Four well-known, legitimate open-source projects — one per ecosystem — were
scanned with their real, unmodified upstream manifests fetched directly from
GitHub. No configuration, no `--internal-prefix`, default rules.

## Results

| Project | Ecosystem | Real dependencies analyzed | Findings | Score |
|---|---|---:|---:|---:|
| [pallets/flask](https://github.com/pallets/flask) | PyPI | 8 | 0 | 100/100 |
| [expressjs/express](https://github.com/expressjs/express) | npm | 44 | 0 | 100/100 |
| [BurntSushi/ripgrep](https://github.com/BurntSushi/ripgrep) | Cargo | 10 | 0 | 100/100 |
| [kubernetes/kubectl](https://github.com/kubernetes/kubectl) | Go | 91 | 0 | 100/100 |
| **Total** | | **153** | **0** | — |

**153 real dependencies across all four ecosystems produced zero false
positives.** Every project scored a clean 100/100.

## Why this matters, and what it does *not* prove

This is evidence that Stowaway's calibration — the corpus-membership gate on
R1 (a suspect must not itself be a known package), the confidence gradient, and
the reservation of CRITICAL for *combinations* rather than single signals —
keeps the false-positive rate low on real, healthy dependency sets. For context,
the research literature reports naive typosquatting detectors reaching
false-positive rates as high as ~75%
([TypoSmart, arXiv:2502.20528](https://arxiv.org/html/2502.20528v1)).

It does **not** prove Stowaway catches every attack. These projects are clean, so
this run measures the false-positive axis only. Detection (true positives) is
measured separately by the fixture suite, which asserts exact rule firings on
inert benign mimics of each attack class — see
[`tests/test_ecosystems.py`](https://github.com/mk12002/Stowaway/blob/main/tests/test_ecosystems.py).

## Reproduce

```sh
# Fetch a real manifest and scan it — expect score 100, zero findings.
curl -fsSL https://raw.githubusercontent.com/pallets/flask/main/pyproject.toml -o /tmp/flask/pyproject.toml
stowaway scan /tmp/flask --format json
```

A clean scan is evidence, not proof. But 0 / 153 is a good place to start from.
