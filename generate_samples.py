#!/usr/bin/env python3
"""Generates sample Nmap XML and Nessus XML files for testing vuln-triage-cli."""

from pathlib import Path

NMAP_SAMPLE = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sV -sC -oX samples/sample_nmap.xml 10.10.14.25" startstr="Fri Dec 11 20:30:00 2026">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="10.10.14.25" addrtype="ipv4"/>
    <hostnames><hostname name="corp-filesrv01.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="21">
        <state state="open" reason="syn-ack"/>
        <service name="ftp" product="vsftpd" version="2.3.4" ostype="Unix"/>
        <script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="7.2p2 Ubuntu 4ubuntu2.8" ostype="Linux"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack"/>
        <service name="microsoft-ds" product="Windows Server 2008 R2 SP1 microsoft-ds" ostype="Windows"/>
        <script id="smb-security-mode" output="message_signing: disabled (dangerous, but default)"/>
      </port>
      <port protocol="tcp" portid="6379">
        <state state="open" reason="syn-ack"/>
        <service name="redis" product="Redis key-value store" version="5.0.7"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

NESSUS_SAMPLE = """<?xml version="1.0" ?>
<NessusClientData_v2>
  <Report name="Internal_VAPT_Scan">
    <ReportHost name="10.10.14.25">
      <HostProperties>
        <tag name="host-ip">10.10.14.25</tag>
        <tag name="operating-system">Microsoft Windows Server 2008 R2 Enterprise Service Pack 1</tag>
      </HostProperties>
      <ReportItem port="445" svc_name="cifs" protocol="tcp" severity="4" pluginID="97833" pluginName="MS17-010: Security Update for Microsoft Windows SMB Server (4013389) (ETERNALBLUE)">
        <cvss3_base_score>9.8</cvss3_base_score>
        <cve>CVE-2017-0144</cve>
        <synopsis>The remote Windows host is affected by multiple vulnerabilities.</synopsis>
        <description>The remote Windows host is missing security update 4013389. It is, therefore, affected by remote code execution vulnerabilities in SMBv1.</description>
        <solution>Apply Microsoft security update 4013389 and disable SMBv1.</solution>
      </ReportItem>
      <ReportItem port="445" svc_name="cifs" protocol="tcp" severity="2" pluginID="57608" pluginName="SMB Signing not required">
        <cvss3_base_score>5.3</cvss3_base_score>
        <synopsis>Signing is not required on the remote SMB server.</synopsis>
        <description>An unauthenticated, remote attacker can exploit this to conduct NTLM relay attacks against the remote host.</description>
        <solution>Enforce message signing in the host's configuration.</solution>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>
"""

def main() -> None:
    Path("samples").mkdir(exist_ok=True)
    Path("samples/sample_nmap.xml").write_text(NMAP_SAMPLE.strip() + "\n", encoding="utf-8")
    Path("samples/sample_nessus.nessus").write_text(NESSUS_SAMPLE.strip() + "\n", encoding="utf-8")
    print("[+] Created samples/sample_nmap.xml and samples/sample_nessus.nessus")

if __name__ == "__main__":
    main()
