# vuln-triage-cli

An AI-assisted command-line vulnerability triage and exploit-mapping tool for **Nmap XML (-oX)** and **Nessus (.nessus)** scan exports. Designed for VAPT engagements to normalize multi-scanner findings, correlate public Metasploit/exploit intelligence, calculate composite triage scores, and generate executive and remediation reports.

## Key Features
- **Multi-Scanner XML Ingestion:** Parses Nmap `-oX` service/NSE outputs and Nessus `.nessus` XML plugin findings into a unified schema.
- **Exploit & Threat-Intel Enrichment:** Maps banners and CVEs to known attack vectors, CISA KEV status, and Metasploit modules.
- **Composite Risk Scoring & SLAs:** Combines CVSS base scores with exploit availability to assign `CRITICAL` (24h), `HIGH` (7d), `MEDIUM` (30d), or `LOW` (90d) remediation SLAs.
- **Dual Reporting (JSON + Markdown):** Outputs machine-readable JSON alongside a structured Markdown VAPT report containing an executive brief, prioritized matrix, and step-by-step remediation playbook.
- **Offline-First with Optional LLM Mode:** Runs zero-dependency offline using Python standard library, with an optional `--llm` flag (`OPENAI_API_KEY`) for dynamic executive summaries.

## Quick Start

1. Generate realistic sample Nmap and Nessus scan files:
   `python3 generate_samples.py`
2. Run vulnerability triage across both scan files:
   `python3 triage.py --nmap samples/sample_nmap.xml --nessus samples/sample_nessus.nessus`
3. Optional LLM-powered executive brief:
   `OPENAI_API_KEY="sk-..." python3 triage.py --nmap samples/sample_nmap.xml --nessus samples/sample_nessus.nessus --llm`

## Sample Reports
Sample generated reports are available in `examples/sample_triage_report.md` and `examples/sample_triage_report.json`.
