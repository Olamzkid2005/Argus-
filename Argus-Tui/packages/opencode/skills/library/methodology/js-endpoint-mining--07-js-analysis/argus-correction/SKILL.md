## Argus correction — source-map extraction

The source-map snippet in this document is superseded by the canonical Argus
procedure:

`skills/overlays/web-exploit/source-leak--hunt-source-leak/references/source-map-extraction.md`

Use it instead of the local snippet. In particular:

- Discover concrete JavaScript URLs from HTML, asset manifests and existing
  reconnaissance results. Do not ask curl to expand `main.*.js`.
- Read each bundle's `sourceMappingURL`; do not assume `${bundle}.map`.
- Retrieve and parse every map independently. Never concatenate `.map` files
  and pass the result to one `json.load()`.
- Reject HTML masquerading as a map, invalid JSON, empty maps and indexed maps
  with an explicit status.
- Resolve `sourceRoot`, reject path traversal and disambiguate duplicate source
  names before writing anything.
- Never execute recovered JavaScript.
