# Modular Open-Source Scanner & Compliance Engine Integrations

VULNEX extends its built-in authorized discovery and vulnerability intelligence framework with five modular, independent open-source engine adapters. Each adapter implements `vulnex.engines.base.ScannerEngineAdapter`, validates authorized target scope before execution, encrypts stored credentials at rest with AES-256-GCM (`VULNEX_CREDENTIALS_KEY`), and normalizes results into `app.finding` (with deduplication) or `app.compliance_assessment`.

## Recommended Integration Priority

| Priority | Engine                      | Purpose                                                       | Protocol / Interface                                                                     |
| -------- | --------------------------- | ------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| 1        | **Greenbone OpenVAS**       | Network vulnerability scanning, service/CVE detection         | GMP XML over TLS (`tls://`), Unix socket (`unix://`), or HTTP bridge + XML report import |
| 2        | **Wazuh**                   | Endpoint vulnerability detection & SCA configuration auditing | Wazuh Manager REST API v4.x (JWT auth)                                                   |
| 3        | **OpenSCAP**                | SCAP/CIS/NIST/PCI/ISO Linux configuration compliance          | `oscap xccdf eval` (strict argv, no shell) + ARF/XCCDF XML import                        |
| 4        | **ProjectDiscovery Nuclei** | Template-based CVE, HTTP, and misconfiguration checks         | `nuclei -jsonl` (strict argv, safe default tags, excludes `dos`/`fuzz`/`intrusive`)      |
| 5        | **DefectDojo**              | Centralized vulnerability aggregation & reporting             | DefectDojo REST API v2 (Token auth, pull & push sync)                                    |

## Configuration & Security Controls

1. **Credential Encryption**: Set `VULNEX_CREDENTIALS_KEY` in `deploy/compose/.env` (generate with `openssl rand -hex 32`). Stored credentials are encrypted with AES-256-GCM before being written to `app.scanner_integration.credentials_ciphertext` and are never returned in API responses or logs.
2. **Scope Enforcement**: Every engine scan re-validates all target assets against the tenant's currently authorized `app.scope_group` (including exclusions and never-allowed ranges) independently of frontend validation.
3. **SSRF & XXE Protection**: Integration endpoint URLs reject cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`), link-local/multicast/unspecified IPs, and disallowed schemes. XML parsers (OpenVAS and OpenSCAP) reject `DOCTYPE` and `ENTITY` declarations.
4. **No Shell Execution**: CLI adapters (`oscap`, `nuclei`) invoke binaries using fixed argument lists (`shell=False`) and reject path traversal (`..`) and destructive template tags.
5. **Compliance Disclaimer**: Automated OpenSCAP and Wazuh SCA results provide technical configuration evidence and do **not** constitute formal regulatory certification or legal compliance.

## Engine Setup Guides

### 1. Greenbone OpenVAS

- Deploy Greenbone Community Containers (see [Greenbone docs](https://greenbone.github.io/docs/latest/22.4/container/)) or `deploy/compose/compose.engines.yaml --profile openvas`.
- In VULNEX Console → **Integrations**, add an `openvas` integration with `tls://<host>:9390` (or GMP HTTP proxy URL) and your GMP username/password.
- Click **Test health** to verify GMP connectivity and version.

### 2. Wazuh Manager

- Deploy Wazuh Manager v4.x (or `--profile wazuh`).
- Add a `wazuh` integration pointing to `https://<wazuh-manager>:55000` with your Wazuh API username/password.
- Running an assessment pulls both endpoint vulnerabilities (`/vulnerability/{agent_id}`) and SCA compliance policies (`/sca/{agent_id}`) for authorized assets matching enrolled Wazuh agents.

### 3. OpenSCAP

- Install `openscap-scanner` and `scap-security-guide` on the API/worker host (or run in a Linux container).
- Add an `openscap` integration (optional `binary_path`, `datastream_path`, `default_profile` in `config`), or import ARF/XCCDF XML directly under **Compliance → Import OpenSCAP ARF XML**.

### 4. ProjectDiscovery Nuclei

- Install `nuclei` binary (`https://github.com/projectdiscovery/nuclei`) and official templates (`nuclei -update-templates`).
- Add a `nuclei` integration. By default, VULNEX runs only safe tags (`cve`, `misconfig`, `exposure`, `ssl`, `http-headers`, `tech`) and explicitly excludes `dos`, `fuzz`, `fuzzing`, `intrusive`, and `bruteforce`.

### 5. DefectDojo

- Deploy DefectDojo (see [docs.defectdojo.com](https://docs.defectdojo.com/) or `--profile defectdojo`).
- Generate an API v2 key in DefectDojo and configure a `defectdojo` integration in VULNEX with `config.engagement_id`.
- Use **Run authorized assessment** to pull active findings, or `POST /api/v1/integrations/{id}/push-defectdojo` to push normalized VULNEX findings to DefectDojo.
