# Importers

Vigilo imports scanner and SBOM output files and merges them into one inventory. You can import from the web app, the REST API or the `vigilo` CLI. The formats below are the ones Vigilo 0.1.0 accepts.

| Format ID | Name | Typical extensions | Produced by |
|---|---|---|---|
| `nessus` | Nessus | `.nessus` | Tenable Nessus |
| `qualys` | Qualys XML | `.xml` | Qualys VMDR and scan reports |
| `openvas` | OpenVAS and Greenbone XML | `.xml` | OpenVAS and Greenbone Community Edition |
| `nuclei` | Nuclei JSON | `.json`, `.jsonl` | ProjectDiscovery Nuclei |
| `trivy` | Trivy JSON | `.json` | Aqua Trivy |
| `grype` | Grype JSON | `.json` | Anchore Grype |
| `sarif` | SARIF | `.sarif`, `.json` | Any tool that writes SARIF 2.1.0 |
| `csv` | CSV with column mapping | `.csv` | Any spreadsheet or export |
| `cyclonedx` | CycloneDX SBOM | `.json`, `.xml` | Syft, cdxgen and other SBOM tools |
| `spdx` | SPDX SBOM | `.json`, `.spdx` | Syft, SPDX tooling |

The list is also available from the API at `GET /api/v1/import-formats`.

## Importing

**Web app.** Open Imports, choose the file, and optionally set the format and the scope (tenant and asset name). Vigilo detects the format from the file when you leave the format on auto-detect.

**REST API.** Send a multipart request with the `file` field. Optional fields are `format`, `tenantId`, `assetName` and `csvMapping` (JSON).

```sh
curl -F file=@scan.nessus -H "Authorization: Bearer $KEY" http://localhost:8080/api/v1/imports
```

The response is the scan record, with counts of new, existing, reopened and fixed findings and any warnings. The API key needs the `import` scope.

**CLI.**

```sh
vigilo import file.nessus
```

Run `vigilo --help` for the options.

## Exporting from each tool

Use the export that includes both findings and host or asset details. Vigilo needs the host to attach each finding to an asset.

- **Nessus.** Open the scan results, choose Export, and select the Nessus (`.nessus`) format.
- **Qualys.** Export the scan or host-based findings report as XML from the Qualys console.
- **OpenVAS and Greenbone.** Open the report and export it in the XML format.
- **Nuclei.** Run `nuclei -u https://app.example -jsonl -o nuclei.jsonl`. Replace the target with your own scope.
- **Trivy.** Run `trivy image --format json --output trivy.json registry.example/app:1.0`.
- **Grype.** Run `grype registry.example/app:1.0 -o json > grype.json`.
- **SARIF.** Export SARIF 2.1.0 from your scanner or code analysis tool.
- **CSV.** Export a file with one finding per row. Map its columns to Vigilo fields in the import dialog. The API takes the same mapping as the `csvMapping` field (JSON).
- **SBOM.** Generate CycloneDX or SPDX JSON, for example `syft registry.example/app:1.0 -o cyclonedx-json=sbom.cdx.json` or `syft registry.example/app:1.0 -o spdx-json=sbom.spdx.json`.

### SBOM matching

SBOM files list software components but do not list vulnerabilities. Vigilo sends the component names and versions to OSV (`querybatch`) and turns the matches into findings for the asset. Without network access to OSV, an SBOM import creates the asset and no vulnerability findings, and the import includes a warning.

## Deduplication

Vigilo identifies a finding by its asset and what was found on it. The dedup key is a SHA-1 hash of the tenant, asset, vulnerability identifier, port, protocol and component. Importing the same finding again updates the existing record instead of creating a second one.

The vulnerability identifier is the first CVE in the finding if there is one. Otherwise it is `<scanner>:<plugin or rule id>`, for example `nessus:19506`.

Findings that one upgrade removes share a fix key, which groups them under Fix Groups. The fix key is built from:

1. The component and fixed version, for example `upgrade:npm/lodash@4.17.21`.
2. Otherwise, a hash of the vendor solution text.
3. Otherwise, the vulnerability identifier.

## Lifecycle

Each finding has one status at a time.

| Status | Meaning |
|---|---|
| New | First seen in an import |
| Open | Seen again and not yet fixed |
| Reopened | Was fixed earlier and is seen again |
| Fixed | An open finding that the newer import no longer reports for that asset |
| Risk Accepted | Accepted for a set period through an approved risk acceptance |

Closing a linked ticket marks its findings as fixed, pending rescan confirmation. The finding is confirmed as fixed only when a later scan no longer reports it.

Only New, Open and Reopened findings count as open exposure.

## Scan diff

Each import is a scan. Open the scan to see the diff against the scan before it for the same scope:

- **New:** findings that first appear in this scan.
- **Fixed:** findings that the scan no longer reports.
- **Reopened:** findings that came back after a fix.
- **Existing:** findings still reported.

The API exposes the diff at `GET /api/v1/scans/:id/diff` with a `change` filter of `new`, `fixed` or `reopened`.

## Limits

- The maximum upload size is 200 MB per file.
- Each request accepts one file.
- Each scan keeps the warnings the parser produced. Check them after an import, because a file can be accepted with rows that were skipped.
