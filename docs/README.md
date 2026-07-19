# Stowaway documentation

Everything beyond the top-level [README](../README.md) lives here.

## Reference

| Doc | What it covers |
|---|---|
| [COMPARISON.md](COMPARISON.md) | How Stowaway relates to GuardDog, OSSGadget, Packj, SCA scanners, and the research literature. |
| [CALIBRATION.md](CALIBRATION.md) | Real-world false-positive results (0 / 153 real dependencies). |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Stowaway's own security stance — it parses untrusted input and never executes it. |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Adding ecosystems and rules; the inert-fixture law. |
| [VISION.md](VISION.md) | What it is, who it's for, non-goals. |

## Marketing / launch content (local-only, not committed)

`blog/`, `social/`, and `images/blog/` hold the launch write-ups, the 12-day
Twitter/X campaign, LinkedIn posts, the publishing guide, and blog covers. They
are **git-ignored on purpose** — working drafts kept local until published, not
part of the shipped repo. The committed [images/](images/) directory still holds
the report screenshots and diagrams the README uses.

## Planning (historical)

[planning/](planning/) holds the original build spec and phased execution plan the
project was built against. Kept for provenance; not needed to use or extend the tool.

## Images

| File | What it is |
|---|---|
| `images/report-hero.png` | Real screenshot: HTML report executive summary + findings table. |
| `images/report-full.png` | Real screenshot: the full HTML report. |
| `images/terminal.svg` | A scan session that trips the P0 CI gate. |
| `images/architecture.svg` | The scan pipeline diagram. |
| `images/blog/cover-0{1,2,3}.png` | Blog cover images (local-only, git-ignored). |
