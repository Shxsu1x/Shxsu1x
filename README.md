# Shxsu1x

Security researcher. I read open-source code looking for the bugs that matter in practice: missing authorization checks, path traversal, injection, and places where untrusted input reaches a privileged operation. Each finding below was disclosed privately through GitHub's advisory process and fixed by the maintainers before it was published.

## Published advisories

12 published advisories across 10 projects.

| Severity | Count |
| --- | --- |
| High | 9 |
| Medium | 2 |
| Low | 1 |

Severity and CVSS scores are the ones the maintainers assigned in the published advisory.

### Access control and data exposure

| Project | Advisory | Severity | Fixed in |
| --- | --- | --- | --- |
| [ForeactLabs/OpenExecutive](https://github.com/ForeactLabs/OpenExecutive) | [Any signed-in teammate can factory-reset the workspace and take ownership](https://github.com/ForeactLabs/OpenExecutive/security/advisories/GHSA-fqcc-wxgc-h6jp) | High, 8.1 | 0.7.8 |
| [marmelab/atomic-crm](https://github.com/marmelab/atomic-crm) | [MCP query/mutate tools: SQL comment bypasses the statement checker, running SQL as `postgres`](https://github.com/marmelab/atomic-crm/security/advisories/GHSA-6pc6-5p8m-f8fc) | High, 8.3 | v1.6.2 |
| [polterguy/magic](https://github.com/polterguy/magic) | [Every AI chat stream, root's included, is broadcast to anonymous `/sockets` clients](https://github.com/polterguy/magic/security/advisories/GHSA-fg4c-fx4x-pf6v) | High, 7.5 | v24.4.22 |
| [frappe/crm](https://github.com/frappe/crm) | [Stored integration credentials sent to unvalidated destinations](https://github.com/frappe/crm/security/advisories/GHSA-xvwr-phqf-m98q) | Medium, 6.3 | 16.1.0 |
| [heymrun/heym](https://github.com/heymrun/heym) | [One-click credential theft through an `anonymous` workflow](https://github.com/heymrun/heym/security/advisories/GHSA-m2cg-mg73-qc82) | Low | v0.0.154 |

### File access and path traversal

| Project | Advisory | Severity | Fixed in |
| --- | --- | --- | --- |
| [mescon/Muximux](https://github.com/mescon/Muximux) | [Arbitrary file read via the `variant` parameter of the dashboard-icon endpoints](https://github.com/mescon/Muximux/security/advisories/GHSA-hmxg-x42v-gfgq) | High, 8.1 | 3.7.3 |
| [datadrivenconstruction/OpenConstructionERP](https://github.com/datadrivenconstruction/OpenConstructionERP) | [Project bundle import can store document paths that read files outside the project](https://github.com/datadrivenconstruction/OpenConstructionERP/security/advisories/GHSA-3p73-3c4g-c39r) | High, 7.1 | 20.5.1 |

### Injection and request smuggling

| Project | Advisory | Severity | Fixed in |
| --- | --- | --- | --- |
| [mescon/Muximux](https://github.com/mescon/Muximux) | [WebSocket upgrade path allows header injection and a second request, escaping `auth_bypass` limits](https://github.com/mescon/Muximux/security/advisories/GHSA-v2x3-5q4j-25fj) | High, 7.5 | 3.7.3 |
| [Ar9av/obsidian-wiki](https://github.com/Ar9av/obsidian-wiki) | [`code-understand` runs a program chosen by the analysed repository's `.env`](https://github.com/Ar9av/obsidian-wiki/security/advisories/GHSA-334c-x34r-49fv) | High, 7.8 | 2026.11.9 |
| [Ar9av/obsidian-wiki](https://github.com/Ar9av/obsidian-wiki) | [ripgrep option injection through file names in `code-understand --since/--changed`](https://github.com/Ar9av/obsidian-wiki/security/advisories/GHSA-vr5p-jr6c-mj2h) | High, 7.8 | 2026.11.9 |

### Cross-site scripting

| Project | Advisory | Severity | Fixed in |
| --- | --- | --- | --- |
| [measure-sh/measure](https://github.com/measure-sh/measure) | [Stored XSS on the dashboard origin via SDK attachments served as HTML/SVG](https://github.com/measure-sh/measure/security/advisories/GHSA-8x28-3ph4-9qrj) | High, 7.3 | 0.15.2 |
| [heymrun/heym](https://github.com/heymrun/heym) | [Stored XSS on the application origin through HTML page workflows](https://github.com/heymrun/heym/security/advisories/GHSA-hhvf-v27f-g7c7) | Medium | 0.0.154 |

## Selected findings

**OpenExecutive: workspace takeover (8.1).** The company reset, snapshot, load and client-slot routes (`/fixtures/*`, `/clients/*`) never checked the caller's role. In a team install, any signed-in teammate could wipe the company data, its backup snapshot and the People list. With no owner left, the same account could then add itself as owner. Single-person installs were not affected.

**atomic-crm: SQL as `postgres` (8.3).** The MCP server validates SQL with a parser and only accepts a single statement, then runs it inside a row-level-security transaction. The parser mishandles a `'` inside a `/* */` comment and sees one statement where PostgreSQL sees several. An injected `commit` ends the restricted transaction, and the statements after it run as the pool's login role, which bypasses RLS. The result is that any CRM user can run SQL as `postgres`.

**Muximux: setup-token theft and config read (8.1).** The icon endpoints used the `variant` query parameter as a file extension without validation. Dot segments were rejected in the URL path but not in the query string, so the handler would return any file the process could read. Before setup this exposes `data/.setup-token`, which lets an unauthenticated visitor finish setup as the first administrator. After setup, a low-privilege user can read `config.yaml`, including password hashes and OIDC secrets.

**Muximux: auth bypass via WebSocket upgrade (7.5).** Upgrade requests were forwarded over a raw connection with the decoded path written straight into the request line. Encoded CR and LF in the path let a client terminate the line early and append a second request. Authorization was decided on the original path, so a client allowed only on a public path could make the backend receive a request for any path and method.

**measure: stored XSS to team takeover (7.3).** SDK attachment names control the stored content type, so a file named `poc.html` is stored as `text/html`. The unauthenticated attachment proxy returned it without `Content-Disposition` or a CSP, on the dashboard origin. In the proof of concept the script acted as the victim and added the attacker to the victim's team as admin.

**OpenConstructionERP: path traversal on bundle import (7.1).** Document names inside an imported `.ocep` bundle became stored file paths without sanitisation, and the download route only checked that the path stayed under the platform data directory. Any signed-in account, including a viewer, could import a bundle and then download files from other projects' uploads. The import route also lacked a role check.

**obsidian-wiki: running code from an analysed repository (7.8, twice).** Analysing a repository is expected to be read-only. One advisory covers a project `.env` choosing the binary that gets executed. The other covers file names beginning with `--pre=` being parsed by ripgrep as its preprocessor option. In both cases a malicious repository gets its own program run as the user.

## How I report

- Private disclosure through the project's advisory channel or security contact, never public issues.
- A proof of concept, the affected code with line references, and the version range.
- No details published until the maintainer has shipped a patch.

## Contact

[github.com/Shxsu1x](https://github.com/Shxsu1x)
