# HIS Supply Chain Sentinel

Hospital Software Supply Chain Dependency Scanner: Detects whether open-source components introduced by HIS/clinical systems contain malicious code or known CVEs, and provides supply chain security audit reports based on the vendor delivery chain characteristics of Chinese hospital scenarios.

## Target Role

Information Technology Department

## Trigger Scenarios

- Pre-compliance assessment review
- Level review evidence collection
- HIS renewal negotiations
- Quarterly inspection

## Core Modules

- **M1**: Filesystem Scanning Engine - Recursively discovers DLL, jar, npm package file paths
- **M2**: CVE Matching Engine - Calls OSV API for batch CVE queries
- **M3**: Report Generator - JSON/HTML dual-format output
- **M4**: SBOM Assistant Generator - CycloneDX format SBOM draft
- **M5**: Contract Clause Generator - Supply chain security requirements contract attachment draft
- **M6**: REST API + Typer CLI - Dual entry points
- **M7**: Dockerfile Deployment - One-click containerized deployment

## Minimum Data Contract

```
Input: scan_target(HIS directory or manifest JSON) + CVE source configuration
Output: report_json + report_html + sbom_draft + contract_attachment
```

## Output Closure

Information Technology Department triggers scan → Extract third-party component fingerprints → Match CVE database → Generate report + SBOM draft + Contract clause suggestions → Export HTML/JSON

## Installation

```bash
pip install -r requirements.txt
```

## Usage

### CLI Scanning

```bash
python -m his_supply_chain_sentinel scan --path ./data/sample_his_dir --format html --output scan_result.html
```

### API Service

```bash
uvicorn src.api:app --host 127.0.0.1 --port 8000
```

### Generate SBOM

```bash
python -m his_supply_chain_sentinel sbom --template --output sbom_draft.json
```

### SBOM Wizard

The SBOM wizard is used by the Information Technology Department when requesting official SBOMs from HIS vendors:

1. **Get blank template**:
   ```bash
   python -m his_supply_chain_sentinel sbom --template --output sbom_blank.json
   ```

2. **Fill in template**: Refer to the comment explanations in `sbom_blank_template.json` and fill in each component's information

3. **Import from CSV/Excel**: If the HIS vendor provides a component list (CSV or Excel format), you can use the following method for conversion:
   - First use `--manifest` parameter to import the component list
   - Then use `--output-sbom` to generate SBOM format

4. **Generate official SBOM draft**:
   ```bash
   python -m his_supply_chain_sentinel sbom --manifest data/vendor_components.json --output sbom_draft.json
   ```

5. **Template file descriptions**:
   - `sbom_blank_template.json`: Blank template for manual filling
   - `sbom_template.json`: Sample template with example components

### Generate Contract Clauses

```bash
python -m his_supply_chain_sentinel contract --scan-id <id>
```

## Acceptance Story

**Scenario**: Engineer Zhang from a tertiary hospital's Information Technology Department needs to conduct a supply chain security review of the HIS system before a level review.

**Trigger**: Two weeks before the review, Zhang receives notice that third-party components need CVE verification.

**Execution**: Using this tool to scan the HIS installation directory, generating a list of 47 third-party components within 10 minutes, discovering 3 high-risk CVEs.

**Output**: Generate HTML report directly for department director reporting, SBOM draft for requesting official SBOM from HIS vendor, contract clause attachment directly pasted into the procurement contract.

---

## Support the Author

If you find this project helpful, feel free to buy me a coffee! ☕

![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| Chain | Address |
|-------|---------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |
