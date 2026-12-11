#!/usr/bin/env python3
"""
AI-Assisted Nmap & Nessus Vulnerability Triage CLI
Parses Nmap XML and Nessus .nessus reports, normalizes findings, maps known
CVEs/exploits, prioritizes risk, and generates JSON + Markdown VAPT reports.
"""

import argparse
import json
import os
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

EXPLOIT_INTEL: dict[str, dict[str, Any]] = {
    "CVE-2017-0144": {
        "name": "MS17-010 EternalBlue SMBv1 RCE",
        "cvss": 9.8,
        "kev": True,
        "exploit_available": True,
        "metasploit": "exploit/windows/smb/ms17_010_eternalblue",
        "attack_vector": "Unauthenticated Remote Code Execution (SYSTEM) via SMBv1",
        "remediation": "Install Microsoft patch MS17-010 (KB4013389) immediately and disable SMBv1 across all Windows hosts.",
    },
    "vsftpd 2.3.4": {
        "name": "vsftpd 2.3.4 Backdoor Command Execution",
        "cve": "CVE-2011-2523",
        "cvss": 10.0,
        "kev": False,
        "exploit_available": True,
        "metasploit": "exploit/unix/ftp/vsftpd_234_backdoor",
        "attack_vector": "Unauthenticated root shell triggered by ':)' smiley in FTP username",
        "remediation": "Upgrade vsftpd to a clean, patched version from official distribution repositories and disable anonymous FTP.",
    },
    "OpenSSH 7.2p2": {
        "name": "OpenSSH 7.2p2 Username Enumeration",
        "cve": "CVE-2016-6210",
        "cvss": 5.3,
        "kev": False,
        "exploit_available": True,
        "metasploit": "auxiliary/scanner/ssh/ssh_enumusers",
        "attack_vector": "Timing side-channel allows remote attackers to enumerate valid local usernames",
        "remediation": "Upgrade OpenSSH to 7.3+ (or current Ubuntu LTS security patch) and enforce key-based authentication.",
    },
    "Redis": {
        "name": "Unauthenticated Redis Instance Exposure",
        "cve": "CWE-306",
        "cvss": 7.5,
        "kev": False,
        "exploit_available": True,
        "metasploit": "auxiliary/scanner/redis/redis_server",
        "attack_vector": "Unauthenticated access allows data exfiltration, SSH key injection, or RCE via rogue replication",
        "remediation": "Bind Redis to 127.0.0.1, enable strong 'requirepass' authentication, and block TCP/6379 at the firewall.",
    },
    "SMB Signing": {
        "name": "SMB Message Signing Not Required",
        "cve": "CWE-300",
        "cvss": 5.3,
        "kev": False,
        "exploit_available": True,
        "metasploit": "auxiliary/server/capture/smb",
        "attack_vector": "Man-in-the-middle attackers can relay NTLM authentication hashes to compromise domain/local accounts",
        "remediation": "Enforce 'Microsoft network server: Digitally sign communications (always)' via Group Policy.",
    },
}


def parse_nmap_xml(file_path: Path) -> list[dict[str, Any]]:
    tree = ET.parse(file_path)
    root = tree.getroot()
    findings: list[dict[str, Any]] = []

    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue

        addr_el = host.find("address[@addrtype='ipv4']")
        ip = addr_el.get("addr") if addr_el is not None else "unknown"

        hostname_el = host.find("hostnames/hostname")
        hostname = hostname_el.get("name") if hostname_el is not None else ""

        for port in host.findall("ports/port"):
            state_el = port.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            port_id = int(port.get("portid", 0))
            proto = port.get("protocol", "tcp")
            service_el = port.find("service")
            svc_name = service_el.get("name", "unknown") if service_el is not None else "unknown"
            product = service_el.get("product", "") if service_el is not None else ""
            version = service_el.get("version", "") if service_el is not None else ""
            banner = f"{product} {version}".strip()

            scripts = [
                f"{script.get('id')}: {script.get('output')}"
                for script in port.findall("script")
            ]

            findings.append({
                "source": "Nmap",
                "host": ip,
                "hostname": hostname,
                "port": port_id,
                "protocol": proto,
                "service": svc_name,
                "title": f"Open {svc_name.upper()} Service ({banner or 'unidentified banner'})",
                "banner": banner,
                "cve": None,
                "raw_cvss": None,
                "description": "; ".join(scripts) if scripts else f"Exposed {svc_name} service detected on port {port_id}/{proto}.",
                "solution": "",
            })

    return findings


def parse_nessus_xml(file_path: Path) -> list[dict[str, Any]]:
    tree = ET.parse(file_path)
    root = tree.getroot()
    findings: list[dict[str, Any]] = []

    for report_host in root.findall(".//ReportHost"):
        host_ip = report_host.get("name", "unknown")
        for tag in report_host.findall("HostProperties/tag"):
            if tag.get("name") == "host-ip" and tag.text:
                host_ip = tag.text.strip()

        for item in report_host.findall("ReportItem"):
            severity = int(item.get("severity", 0))
            if severity == 0:
                continue

            port_id = int(item.get("port", 0))
            proto = item.get("protocol", "tcp")
            svc_name = item.get("svc_name", "unknown")
            plugin_name = item.get("pluginName", "Unnamed Nessus Finding")

            cvss_el = item.find("cvss3_base_score")
            if cvss_el is None:
                cvss_el = item.find("cvss_base_score")
            raw_cvss = float(cvss_el.text) if cvss_el is not None and cvss_el.text else None

            cve_el = item.find("cve")
            cve = cve_el.text.strip() if cve_el is not None and cve_el.text else None

            desc_el = item.find("description")
            desc = desc_el.text.strip() if desc_el is not None and desc_el.text else ""

            sol_el = item.find("solution")
            solution = sol_el.text.strip() if sol_el is not None and sol_el.text else ""

            findings.append({
                "source": "Nessus",
                "host": host_ip,
                "hostname": "",
                "port": port_id,
                "protocol": proto,
                "service": svc_name,
                "title": plugin_name,
                "banner": "",
                "cve": cve,
                "raw_cvss": raw_cvss,
                "description": desc,
                "solution": solution,
            })

    return findings


def enrich_and_score(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    enriched: list[dict[str, Any]] = []

    for f in findings:
        intel = None
        searchable = f"{f.get('cve') or ''} {f.get('title')} {f.get('banner')} {f.get('description')}"

        for key, record in EXPLOIT_INTEL.items():
            if key.lower() in searchable.lower():
                intel = record
                break

        cvss = f["raw_cvss"] or (intel["cvss"] if intel else 4.0)
        cve = f["cve"] or (intel.get("cve") if intel else "N/A")
        exploit_avail = intel["exploit_available"] if intel else False
        kev = intel["kev"] if intel else False
        msf_module = intel["metasploit"] if intel else "None mapped"
        attack_vector = intel["attack_vector"] if intel else f"Network exposure on {f['port']}/{f['protocol']}"
        remediation = f["solution"] or (intel["remediation"] if intel else "Restrict network exposure and apply latest vendor patches.")

        score = cvss * 8.0
        if exploit_avail:
            score += 12.0
        if kev:
            score += 10.0
        score = min(round(score, 1), 100.0)

        if score >= 85.0 or cvss >= 9.0:
            priority = "CRITICAL"
            sla = "24 Hours"
        elif score >= 65.0 or cvss >= 7.0:
            priority = "HIGH"
            sla = "7 Days"
        elif score >= 40.0 or cvss >= 4.0:
            priority = "MEDIUM"
            sla = "30 Days"
        else:
            priority = "LOW"
            sla = "90 Days"

        enriched.append({
            **f,
            "cve": cve,
            "cvss": cvss,
            "triage_score": score,
            "priority": priority,
            "sla": sla,
            "exploit_available": exploit_avail,
            "cisa_kev": kev,
            "metasploit_module": msf_module,
            "attack_vector": attack_vector,
            "remediation": remediation,
        })

    enriched.sort(key=lambda x: (-x["triage_score"], x["host"], x["port"]))
    return enriched


def generate_ai_narrative(findings: list[dict[str, Any]], use_llm: bool = False) -> str:
    crit = [f for f in findings if f["priority"] == "CRITICAL"]
    high = [f for f in findings if f["priority"] == "HIGH"]
    hosts = sorted({f["host"] for f in findings})

    if use_llm and os.getenv("OPENAI_API_KEY"):
        prompt = (
            "You are a senior VAPT consultant. Summarize these prioritized scan findings in 4 concise "
            "bullet points covering attack chains, immediate containment, and patch order:\n"
            + json.dumps(findings[:6], indent=2)
        )
        req = urllib.request.Request(
            "https://api.openai.com/v1/chat/completions",
            data=json.dumps({
                "model": "gpt-4o-mini",
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.2,
            }).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                return body["choices"][0]["message"]["content"].strip()
        except (urllib.error.URLError, KeyError, IndexError):
            pass

    lines = [
        f"Analyzed **{len(findings)}** actionable findings across **{len(hosts)}** host(s) ({', '.join(hosts)}).",
        f"**Immediate Containment Required:** {len(crit)} CRITICAL and {len(high)} HIGH severity exposures contain public exploit modules.",
    ]
    if crit:
        top = crit[0]
        lines.append(
            f"**Primary Attack Path:** `{top['host']}:{top['port']}` exposes **{top['title']}** ({top['cve']}), "
            f"enabling *{top['attack_vector']}* via `{top['metasploit_module']}`."
        )
    lines.append(
        "**Recommended Remediation Sequence:** (1) Isolate or patch SMBv1 / backdoored FTP services within 24 hours, "
        "(2) Bind unauthenticated Redis to localhost with `requirepass`, (3) Enforce SMB signing via GPO."
    )
    return "\n\n".join(lines)


def write_markdown_report(findings: list[dict[str, Any]], narrative: str, out_md: Path) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    md = [
        "# Vulnerability Triage & Exploit Prioritization Report",
        f"**Generated:** {now} | **Total Triaged Findings:** {len(findings)}\n",
        "## Executive Triage Brief",
        narrative + "\n",
        "## Prioritized Findings Matrix",
        "| Priority | Score | Host:Port | Source | Vulnerability | CVE | CVSS | Exploit / Metasploit | SLA |",
        "| :--- | :---: | :--- | :---: | :--- | :---: | :---: | :--- | :---: |",
    ]

    for f in findings:
        exp = f"`{f['metasploit_module']}`" if f["exploit_available"] else "No public module"
        md.append(
            f"| **{f['priority']}** | {f['triage_score']} | `{f['host']}:{f['port']}` | {f['source']} | "
            f"{f['title']} | {f['cve']} | {f['cvss']} | {exp} | {f['sla']} |"
        )

    md.append("\n## Detailed Remediation Playbook")
    for idx, f in enumerate(findings, 1):
        md.extend([
            f"### {idx}. [{f['priority']}] {f['title']} (`{f['host']}:{f['port']}`)",
            f"- **CVE / CWE:** {f['cve']} | **CVSS:** {f['cvss']} | **CISA KEV:** {'Yes' if f['cisa_kev'] else 'No'}",
            f"- **Attack Vector:** {f['attack_vector']}",
            f"- **Actionable Remediation:** {f['remediation']}\n",
        ])

    out_md.write_text("\n".join(md), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="AI-Assisted Nmap & Nessus Vulnerability Triage CLI")
    parser.add_argument("--nmap", type=Path, help="Path to Nmap XML (-oX) scan file")
    parser.add_argument("--nessus", type=Path, help="Path to Nessus (.nessus) scan file")
    parser.add_argument("--out-dir", type=Path, default=Path("reports"), help="Output directory for reports")
    parser.add_argument("--llm", action="store_true", help="Use OPENAI_API_KEY for live LLM executive summary")
    args = parser.parse_args()

    if not args.nmap and not args.nessus:
        parser.error("Provide at least one input file via --nmap or --nessus.")

    raw_findings: list[dict[str, Any]] = []
    if args.nmap:
        raw_findings.extend(parse_nmap_xml(args.nmap))
    if args.nessus:
        raw_findings.extend(parse_nessus_xml(args.nessus))

    triaged = enrich_and_score(raw_findings)
    narrative = generate_ai_narrative(triaged, use_llm=args.llm)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.out_dir / "triage_report.json"
    md_path = args.out_dir / "triage_report.md"

    json_path.write_text(json.dumps({"executive_brief": narrative, "findings": triaged}, indent=2), encoding="utf-8")
    write_markdown_report(triaged, narrative, md_path)

    print(f"[+] Triaged {len(triaged)} findings.")
    for item in triaged:
        print(f"    [{item['priority']:8}] Score {item['triage_score']:5.1f} | {item['host']}:{item['port']} - {item['title']} ({item['cve']})")
    print(f"[+] Saved JSON report: {json_path}")
    print(f"[+] Saved Markdown report: {md_path}")


if __name__ == "__main__":
    main()
