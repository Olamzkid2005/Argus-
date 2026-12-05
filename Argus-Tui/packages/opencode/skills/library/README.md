# Argus Skill Library (imported)

This directory holds an imported, read-only collection of cybersecurity skill
documents. It is **knowledge, not authority**: nothing in this tree can execute a
tool, expand scope, change a tool's eligibility or confirm a finding.

- Upstream: https://github.com/aels/redcat
- Pinned commit: `492d4788c30ed225f30d2a17ef907cdab9514cb6`
- Library version: `redcat@492d4788c30e`
- Imported skills: 618 of 1687 declared upstream

## Layout

| Path | Purpose |
|---|---|
| `<category>/<cluster>--<skill>/` | Original skill documents, directory structure preserved |
| `argus-index.json` | Generated discovery index (metadata + hashes) |
| `SOURCE.json` | Upstream repository, pinned commit and import date |
| `CONTENT-MANIFEST.jsonl` | One line per imported file: path + SHA-256 |
| `EXCLUSIONS.tsv` | Every declared skill that was not imported, with the reason |
| `IMPORT-REPORT.md` | Human-readable import and licence audit |
| `upstream/` | Upstream metadata preserved verbatim (INDEX/MANIFEST/LINKS/LICENSES/GAPS, NOTICE, licences) |

## Licensing

Imported documents were distributed only under licences that permit
redistribution (MIT, Apache-2.0, Unlicense, MulanPSL-2.0, and RedCat's own MIT
glue). Copyleft (AGPL), non-commercial and unlicensed material was excluded and is
recorded per skill in `EXCLUSIONS.tsv`. The upstream metadata under
`upstream/` is preserved so those exclusions stay auditable.

Each imported skill keeps its source repository, original path and licence in
`argus-index.json` and in `upstream/MANIFEST.tsv` / `upstream/LINKS.tsv`.

## Updating

Updates are deliberate. They are produced by re-running the importer against a
new pinned upstream commit:

```sh
bun run skills/import/import-upstream.ts --source <redcat-checkout> --expect-commit <sha>
```

An updated library changes the `libraryVersion` recorded here and in every new
skill reference. Engagements already in progress keep the version they selected;
recovery verifies content hashes and reports a mismatch instead of silently
swapping content.
