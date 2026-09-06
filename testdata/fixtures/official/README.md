# Official Surge fixtures

These fixtures are extracted or composed from the official Surge manual:

- https://manual.nssurge.com/

## Layout

| Path | Meaning |
|------|---------|
| `snippets/` | Raw code blocks scraped from manual HTML pages |
| `composed/` | Complete profiles assembled from official examples so the parser can load a full document |
| `MANIFEST.json` | Snippet → source URL mapping |

## Regeneration

```bash
# Requires network access to manual.nssurge.com
./scripts/fetch-surge-fixtures.sh
```

## License / attribution

Examples belong to Surge Networks Inc. documentation. They are used here only as
compatibility test inputs for an independent open-source parser.
