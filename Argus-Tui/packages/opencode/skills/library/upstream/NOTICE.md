# NOTICE — attribution and provenance

RedCat integrates original code with content adapted or collected from upstream sources.
The root MIT license covers only RedCat integration glue and local RedCat-authored content.
Upstream works retain their own licenses and usage terms.

## Framework

- **Black-cat** — https://github.com/0rangec3t/Black-cat (v1.1.0)
  - Source of adapted methodology: authorization gate, hypothesis-driven state machine, case ledger, evidence chain, decision gates, and runtime adaptation.
- **reverse-skill** — https://github.com/zhaoxuya520/reverse-skill
  - Engineering patterns: deterministic routing, entry gate, routing-coherence checks, RFC 2119 semantics, and tool-index discipline.
  - License evidence: MIT; see `library/upstream-licenses/zhaoxuya520__reverse-skill.txt`.

## Library

The current index contains **1,687 skills**:

- 1,685 skills from 112 upstream GitHub repositories;
- 2 local RedCat skills covered by the root license.

Per-skill provenance:

- `library/MANIFEST.tsv` — source repository, original path, scores, and collection directory;
- `library/LINKS.tsv` — source URL, pinned commit where available;
- `library/LICENSES.tsv` — downloaded license evidence and detection result where a public license file was found;
- `library/upstream-licenses/` — upstream license texts used as evidence;
- `library/GAPS.tsv` — 136 task clusters with no adequate skill in the evaluated corpus.

A public repository without a license does not itself grant redistribution rights.
Content that requires specific upstream terms remains subject to those terms.
Review obligations before redistributing or using a specific skill commercially.

Authorized-security-testing use only.
