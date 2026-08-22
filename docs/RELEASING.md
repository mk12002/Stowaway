# Releasing Stowaway

This is the end-to-end release flow: cut a version, publish to PyPI, and archive
the release with a citable DOI. Most of it is automated by workflows in
`.github/workflows/`; the parts that need your accounts are called out.

## One-time setup (do these once)

1. **PyPI Trusted Publishing.** On PyPI, add a *trusted publisher* for this repo:
   workflow `release.yml`, environment `pypi`. No API token is stored in the repo
   — publishing uses OIDC. (Until this is done, tagging still builds and checks
   the distributions; only the upload step fails.)
2. **Zenodo ↔ GitHub.** Sign in to <https://zenodo.org> with GitHub, open
   *Account → GitHub*, and flip the switch **on** for the `Stowaway` repo. Zenodo
   will archive future releases and mint a DOI for each, plus a *concept DOI* that
   always points at the latest version. `.zenodo.json` in the repo root supplies
   the metadata.
3. **GitHub Pages.** Settings → Pages → Source = **GitHub Actions**, so the
   `docs.yml` workflow can deploy the docs site.

## Cutting a release

1. Update `CHANGELOG.md`: move items from `[Unreleased]` into a new dated version
   section. Bump `version` in `pyproject.toml`, `src/stowaway/__init__.py`, and
   `CITATION.cff` (keep them identical).
2. Commit, then tag and push:
   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```
3. The **`release.yml`** workflow fires on the `v*` tag: it builds the sdist +
   wheel, runs `twine check`, publishes to PyPI via Trusted Publishing, and
   creates a GitHub Release with the built artifacts attached.
4. Because the repo is enabled on Zenodo, that GitHub Release is archived and a
   **DOI is minted automatically**.

## After the first DOI

Add the badge to `README.md` (there is a placeholder in the *Citing Stowaway*
section) and update `CITATION.cff` with a `doi:` field and `identifiers:` entry.
Use the **concept DOI** (the one that resolves to the latest version) for the
README badge, and the **version DOI** when citing a specific release.

## Versioning

Stowaway follows [Semantic Versioning](https://semver.org). Pre-1.0, the public
surface (the `stowaway` CLI flags and the `import stowaway` API) may still change;
such changes are called out in `CHANGELOG.md`.
