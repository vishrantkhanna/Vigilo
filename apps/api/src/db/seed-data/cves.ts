// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vishrant Khanna and VIGILO contributors
/**
 * SAMPLE DATA ONLY. A curated list of real, public CVEs used to populate the demo database.
 * Scores, vectors, dates and CISA KEV details are recorded from public sources as a sample
 * snapshot and may be slightly out of date; EPSS values are rough approximations of a sample
 * snapshot, not live data. Always consult NVD, CISA KEV and FIRST EPSS for authoritative values.
 *
 * `on` says which kinds of asset a CVE can plausibly appear on:
 *   l Linux host   w Windows host   s Windows workstation only   v Windows server only
 *   m Windows mail server   a web or application server   d database server
 *   n network or security appliance (vendor must match)   c container or application (package scanning)
 *   x any asset
 */
export interface SeedCve {
  id: string;
  title: string;
  cvss3: number;
  vector: string;
  published: string;
  vendor: string;
  product: string;
  epss: number;
  on: string;
  kev?: { added: string; due: string; ransomware?: boolean };
  /** Package-level fix: groups findings across assets by component and version. */
  pkg?: { name: string; eco: string; fixed: string };
  /** Shared remediation text, so related findings land in one fix group. */
  fix?: string;
  exploit: boolean;
  cwe?: string;
}

const NET = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'; // 9.8
const NETS = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'; // 10.0
const LPE = 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'; // 7.8
const AUTH = 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'; // 8.8
const DOS = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H'; // 7.5
const CONF = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'; // 7.5
const XSS = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'; // 6.1
const LOWAV = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N'; // 3.7
const MS_FIX = 'Install the latest Microsoft cumulative security update';
const PKG = (name: string, eco: string, fixed: string) => ({ name, eco, fixed });

function c(
  id: string, title: string, cvss3: number, vector: string, published: string, vendor: string, product: string, epss: number, on: string,
  o: { kev?: [string, string] | [string, string, boolean]; pkg?: SeedCve['pkg']; fix?: string; exploit?: boolean; cwe?: string } = {},
): SeedCve {
  const kev = o.kev ? { added: o.kev[0], due: o.kev[1], ransomware: o.kev[2] === true } : undefined;
  return { id, title, cvss3, vector, published, vendor, product, epss, on, kev, pkg: o.pkg, fix: o.fix, cwe: o.cwe, exploit: o.exploit ?? (!!kev || epss >= 0.5) };
}

export const SEED_CVES: SeedCve[] = [
  // Actively exploited (CISA KEV), widely known
  c('CVE-2021-44228', 'Apache Log4j2 JNDI Remote Code Execution (Log4Shell)', 10.0, NETS, '2021-12-10', 'Apache', 'Log4j', 0.97, 'ac', { kev: ['2021-12-10', '2021-12-24', true], pkg: PKG('log4j-core', 'maven', '2.17.1'), cwe: 'CWE-917' }),
  c('CVE-2021-45046', 'Apache Log4j2 Incomplete Fix for Log4Shell', 9.0, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H', '2021-12-14', 'Apache', 'Log4j', 0.95, 'ac', { kev: ['2023-05-01', '2023-05-22'], pkg: PKG('log4j-core', 'maven', '2.17.1') }),
  c('CVE-2021-45105', 'Apache Log4j2 Uncontrolled Recursion Denial of Service', 5.9, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H', '2021-12-18', 'Apache', 'Log4j', 0.5, 'ac', { pkg: PKG('log4j-core', 'maven', '2.17.1') }),
  c('CVE-2023-4966', 'Citrix NetScaler ADC and Gateway Sensitive Information Disclosure (Citrix Bleed)', 9.4, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L', '2023-10-10', 'Citrix', 'NetScaler ADC', 0.97, 'n', { kev: ['2023-10-18', '2023-11-08', true] }),
  c('CVE-2023-3519', 'Citrix NetScaler ADC and Gateway Unauthenticated Remote Code Execution', 9.8, NET, '2023-07-19', 'Citrix', 'NetScaler ADC', 0.97, 'n', { kev: ['2023-07-19', '2023-08-09'] }),
  c('CVE-2019-19781', 'Citrix ADC and Gateway Directory Traversal', 9.8, NET, '2019-12-27', 'Citrix', 'NetScaler ADC', 0.97, 'n', { kev: ['2021-11-03', '2022-05-03', true] }),
  c('CVE-2024-3400', 'Palo Alto PAN-OS GlobalProtect Command Injection', 10.0, NETS, '2024-04-12', 'Palo Alto Networks', 'PAN-OS', 0.96, 'n', { kev: ['2024-04-12', '2024-04-19'] }),
  c('CVE-2024-0012', 'Palo Alto PAN-OS Management Interface Authentication Bypass', 9.8, NET, '2024-11-18', 'Palo Alto Networks', 'PAN-OS', 0.94, 'n', { kev: ['2024-11-18', '2024-12-09'] }),
  c('CVE-2023-34362', 'Progress MOVEit Transfer SQL Injection', 9.8, NET, '2023-06-02', 'Progress', 'MOVEit Transfer', 0.97, 'v', { kev: ['2023-06-02', '2023-06-23', true], fix: 'Upgrade Progress MOVEit Transfer to a fixed release' }),
  c('CVE-2023-22515', 'Atlassian Confluence Data Center Broken Access Control', 10.0, NETS, '2023-10-04', 'Atlassian', 'Confluence', 0.96, 'a', { kev: ['2023-10-05', '2023-10-13'], fix: 'Upgrade Atlassian Confluence to a fixed release' }),
  c('CVE-2023-22518', 'Atlassian Confluence Improper Authorization', 10.0, NETS, '2023-10-31', 'Atlassian', 'Confluence', 0.96, 'a', { kev: ['2023-11-07', '2023-11-28', true], fix: 'Upgrade Atlassian Confluence to a fixed release' }),
  c('CVE-2022-26134', 'Atlassian Confluence OGNL Injection Remote Code Execution', 9.8, NET, '2022-06-03', 'Atlassian', 'Confluence', 0.97, 'a', { kev: ['2022-06-02', '2022-06-06'], fix: 'Upgrade Atlassian Confluence to a fixed release' }),
  c('CVE-2021-26084', 'Atlassian Confluence OGNL Injection', 9.8, NET, '2021-08-30', 'Atlassian', 'Confluence', 0.97, 'a', { kev: ['2021-11-03', '2021-09-17'], fix: 'Upgrade Atlassian Confluence to a fixed release' }),
  c('CVE-2023-46805', 'Ivanti Connect Secure and Policy Secure Authentication Bypass', 8.2, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N', '2024-01-12', 'Ivanti', 'Connect Secure', 0.96, 'n', { kev: ['2024-01-10', '2024-01-22'] }),
  c('CVE-2024-21887', 'Ivanti Connect Secure and Policy Secure Command Injection', 9.1, 'CVSS:3.1/AV:N/AC:L/PR:A/UI:N/S:C/C:H/I:H/A:H', '2024-01-12', 'Ivanti', 'Connect Secure', 0.97, 'n', { kev: ['2024-01-10', '2024-01-22'] }),
  c('CVE-2019-11510', 'Pulse Connect Secure Arbitrary File Read', 10.0, NETS, '2019-05-08', 'Ivanti', 'Connect Secure', 0.97, 'n', { kev: ['2021-11-03', '2021-05-03', true] }),
  c('CVE-2024-21762', 'Fortinet FortiOS SSL VPN Out-of-Bounds Write', 9.8, NET, '2024-02-09', 'Fortinet', 'FortiOS', 0.94, 'n', { kev: ['2024-02-09', '2024-02-16', true] }),
  c('CVE-2023-27997', 'Fortinet FortiOS SSL VPN Heap Overflow', 9.8, NET, '2023-06-13', 'Fortinet', 'FortiOS', 0.9, 'n', { kev: ['2023-06-13', '2023-07-04'] }),
  c('CVE-2022-42475', 'Fortinet FortiOS sslvpnd Heap-Based Buffer Overflow', 9.8, NET, '2022-12-13', 'Fortinet', 'FortiOS', 0.94, 'n', { kev: ['2022-12-13', '2023-01-03'] }),
  c('CVE-2022-40684', 'Fortinet FortiOS and FortiProxy Authentication Bypass', 9.8, NET, '2022-10-18', 'Fortinet', 'FortiOS', 0.97, 'n', { kev: ['2022-10-11', '2022-11-01'] }),
  c('CVE-2018-13379', 'Fortinet FortiOS SSL VPN Path Traversal', 9.8, NET, '2019-06-04', 'Fortinet', 'FortiOS', 0.97, 'n', { kev: ['2021-11-03', '2021-05-03', true] }),
  c('CVE-2023-48788', 'Fortinet FortiClient EMS SQL Injection', 9.8, NET, '2024-03-12', 'Fortinet', 'FortiClient EMS', 0.9, 'n', { kev: ['2024-03-25', '2024-04-15'] }),
  c('CVE-2024-47575', 'Fortinet FortiManager Missing Authentication for Critical Function', 9.8, NET, '2024-10-23', 'Fortinet', 'FortiManager', 0.9, 'n', { kev: ['2024-10-23', '2024-11-13'] }),
  c('CVE-2023-20198', 'Cisco IOS XE Web UI Privilege Escalation', 10.0, NETS, '2023-10-16', 'Cisco', 'IOS XE', 0.96, 'n', { kev: ['2023-10-16', '2023-10-20'] }),
  c('CVE-2023-20273', 'Cisco IOS XE Web UI Command Injection', 7.2, 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H', '2023-10-16', 'Cisco', 'IOS XE', 0.9, 'n', { kev: ['2023-10-23', '2023-10-30'] }),
  c('CVE-2018-0171', 'Cisco IOS and IOS XE Smart Install Remote Code Execution', 9.8, NET, '2018-03-28', 'Cisco', 'IOS XE', 0.97, 'n', { kev: ['2021-11-03', '2022-05-03'] }),
  c('CVE-2024-20353', 'Cisco ASA and FTD Denial of Service', 8.6, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H', '2024-04-24', 'Cisco', 'ASA', 0.8, 'n', { kev: ['2024-04-24', '2024-05-01'] }),
  c('CVE-2022-1388', 'F5 BIG-IP iControl REST Authentication Bypass', 9.8, NET, '2022-05-05', 'F5', 'BIG-IP', 0.97, 'n', { kev: ['2022-05-10', '2022-05-31'] }),
  c('CVE-2020-5902', 'F5 BIG-IP Traffic Management User Interface Remote Code Execution', 9.8, NET, '2020-07-01', 'F5', 'BIG-IP', 0.97, 'n', { kev: ['2021-11-03', '2021-11-17'] }),
  c('CVE-2021-22986', 'F5 BIG-IP iControl REST Remote Code Execution', 9.8, NET, '2021-03-31', 'F5', 'BIG-IP', 0.97, 'n', { kev: ['2021-11-03', '2021-04-21'] }),
  c('CVE-2023-36844', 'Juniper Junos J-Web PHP External Variable Modification', 5.3, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N', '2023-08-17', 'Juniper', 'Junos OS', 0.9, 'n', { kev: ['2023-11-13', '2023-12-04'] }),
  c('CVE-2024-40766', 'SonicWall SonicOS Improper Access Control', 9.8, NET, '2024-08-23', 'SonicWall', 'SonicOS', 0.9, 'n', { kev: ['2024-09-09', '2024-09-30', true] }),
  c('CVE-2022-1040', 'Sophos Firewall Authentication Bypass', 9.8, NET, '2022-03-25', 'Sophos', 'Sophos Firewall', 0.97, 'n', { kev: ['2022-03-25', '2022-04-15'] }),
  c('CVE-2022-3236', 'Sophos Firewall User Portal and Webadmin Code Injection', 9.8, NET, '2022-09-23', 'Sophos', 'Sophos Firewall', 0.95, 'n', { kev: ['2022-09-23', '2022-10-14'] }),
  c('CVE-2024-1709', 'ConnectWise ScreenConnect Authentication Bypass', 10.0, NETS, '2024-02-21', 'ConnectWise', 'ScreenConnect', 0.97, 'a', { kev: ['2024-02-22', '2024-02-29', true], fix: 'Upgrade ConnectWise ScreenConnect to a fixed release' }),
  c('CVE-2023-27350', 'PaperCut NG and MF Improper Access Control', 9.8, NET, '2023-04-20', 'PaperCut', 'PaperCut MF', 0.97, 'v', { kev: ['2023-04-21', '2023-05-12', true], fix: 'Upgrade PaperCut to a fixed release' }),
  c('CVE-2023-0669', 'Fortra GoAnywhere MFT Pre-Authentication Command Injection', 7.2, 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H', '2023-02-06', 'Fortra', 'GoAnywhere MFT', 0.97, 'v', { kev: ['2023-02-10', '2023-03-03', true], fix: 'Upgrade Fortra GoAnywhere MFT to a fixed release' }),
  c('CVE-2023-2868', 'Barracuda Email Security Gateway Remote Command Injection', 9.8, NET, '2023-05-24', 'Barracuda', 'Email Security Gateway', 0.97, 'n', { kev: ['2023-05-24', '2023-06-14'] }),
  c('CVE-2023-42793', 'JetBrains TeamCity Authentication Bypass', 9.8, NET, '2023-09-19', 'JetBrains', 'TeamCity', 0.97, 'a', { kev: ['2023-10-04', '2023-10-25', true], fix: 'Upgrade JetBrains TeamCity to a fixed release' }),
  c('CVE-2024-27198', 'JetBrains TeamCity Authentication Bypass', 9.8, NET, '2024-03-04', 'JetBrains', 'TeamCity', 0.97, 'a', { kev: ['2024-03-07', '2024-03-28', true], fix: 'Upgrade JetBrains TeamCity to a fixed release' }),
  c('CVE-2024-23897', 'Jenkins CLI Arbitrary File Read', 9.8, NET, '2024-01-24', 'Jenkins', 'Jenkins', 0.97, 'a', { kev: ['2024-08-19', '2024-09-09', true], pkg: PKG('jenkins-core', 'maven', '2.442') }),
  c('CVE-2024-4577', 'PHP-CGI Argument Injection on Windows', 9.8, NET, '2024-06-09', 'PHP', 'PHP', 0.97, 'v', { kev: ['2024-06-12', '2024-07-03', true], pkg: PKG('php', 'os', '8.3.8') }),
  c('CVE-2023-46604', 'Apache ActiveMQ Deserialization Remote Code Execution', 10.0, NETS, '2023-10-27', 'Apache', 'ActiveMQ', 0.97, 'ac', { kev: ['2023-11-02', '2023-11-23', true], pkg: PKG('activemq-broker', 'maven', '5.15.16') }),
  c('CVE-2022-47966', 'Zoho ManageEngine Unauthenticated Remote Code Execution', 9.8, NET, '2023-01-18', 'Zoho', 'ManageEngine', 0.97, 'v', { kev: ['2023-01-23', '2023-02-13'], fix: 'Upgrade Zoho ManageEngine to a fixed release' }),
  c('CVE-2021-22205', 'GitLab ExifTool Remote Code Execution', 9.9, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', '2021-04-23', 'GitLab', 'GitLab', 0.97, 'al', { kev: ['2021-11-03', '2021-11-17'], fix: 'Upgrade GitLab to a fixed release' }),
  c('CVE-2022-22963', 'Spring Cloud Function SpEL Remote Code Execution', 9.8, NET, '2022-04-01', 'VMware', 'Spring Cloud Function', 0.97, 'ac', { kev: ['2022-08-25', '2022-09-15'], pkg: PKG('spring-cloud-function-context', 'maven', '3.1.7') }),
  c('CVE-2022-22965', 'Spring Framework Remote Code Execution (Spring4Shell)', 9.8, NET, '2022-04-01', 'VMware', 'Spring Framework', 0.97, 'ac', { kev: ['2022-04-04', '2022-04-25', true], pkg: PKG('spring-beans', 'maven', '5.3.18') }),
  c('CVE-2017-5638', 'Apache Struts 2 Jakarta Multipart Parser Remote Code Execution', 10.0, NETS, '2017-03-11', 'Apache', 'Struts', 0.97, 'ac', { kev: ['2021-11-03', '2022-05-03', true], pkg: PKG('struts2-core', 'maven', '2.3.32') }),
  c('CVE-2023-50164', 'Apache Struts 2 File Upload Path Traversal', 9.8, NET, '2023-12-07', 'Apache', 'Struts', 0.9, 'ac', { pkg: PKG('struts2-core', 'maven', '6.3.0.2') }),
  c('CVE-2018-7600', 'Drupal Core Remote Code Execution (Drupalgeddon2)', 9.8, NET, '2018-04-13', 'Drupal', 'Drupal', 0.97, 'ac', { kev: ['2021-11-03', '2022-05-03'], pkg: PKG('drupal/core', 'composer', '8.5.1') }),
  c('CVE-2021-41773', 'Apache HTTP Server 2.4.49 Path Traversal', 7.5, CONF, '2021-10-05', 'Apache', 'HTTP Server', 0.97, 'al', { kev: ['2021-11-03', '2021-11-17'], pkg: PKG('httpd', 'os', '2.4.51') }),
  c('CVE-2021-42013', 'Apache HTTP Server 2.4.50 Path Traversal and Remote Code Execution', 9.8, NET, '2021-10-07', 'Apache', 'HTTP Server', 0.97, 'al', { kev: ['2021-11-03', '2021-11-17'], pkg: PKG('httpd', 'os', '2.4.51') }),
  c('CVE-2014-0160', 'OpenSSL TLS Heartbeat Information Disclosure (Heartbleed)', 7.5, CONF, '2014-04-07', 'OpenSSL', 'OpenSSL', 0.97, 'l', { kev: ['2022-05-04', '2022-05-25'], pkg: PKG('openssl', 'os', '1.0.1g') }),
  c('CVE-2014-6271', 'GNU Bash Environment Variable Command Injection (Shellshock)', 9.8, NET, '2014-09-24', 'GNU', 'Bash', 0.97, 'l', { kev: ['2022-01-24', '2022-02-07'], pkg: PKG('bash', 'os', '4.3-7ubuntu1.4') }),
  c('CVE-2021-3156', 'Sudo Heap-Based Buffer Overflow (Baron Samedit)', 7.8, LPE, '2021-01-26', 'Sudo', 'sudo', 0.97, 'l', { kev: ['2022-04-06', '2022-04-27'], pkg: PKG('sudo', 'os', '1.9.5p2') }),
  c('CVE-2021-4034', 'Polkit pkexec Local Privilege Escalation (PwnKit)', 7.8, LPE, '2022-01-28', 'Red Hat', 'polkit', 0.97, 'l', { kev: ['2022-06-27', '2022-07-18'], pkg: PKG('polkit', 'os', '0.105-26ubuntu1.3') }),
  c('CVE-2022-0847', 'Linux Kernel Dirty Pipe Privilege Escalation', 7.8, LPE, '2022-03-10', 'Linux', 'Linux Kernel', 0.92, 'l', { kev: ['2022-04-25', '2022-05-16'], pkg: PKG('linux-image', 'os', '5.16.11') }),
  c('CVE-2016-5195', 'Linux Kernel Race Condition Privilege Escalation (Dirty COW)', 7.0, 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H', '2016-11-10', 'Linux', 'Linux Kernel', 0.95, 'l', { kev: ['2022-03-03', '2022-03-24'], pkg: PKG('linux-image', 'os', '4.8.3') }),
  c('CVE-2024-1086', 'Linux Kernel nf_tables Use-After-Free Privilege Escalation', 7.8, LPE, '2024-01-31', 'Linux', 'Linux Kernel', 0.6, 'l', { kev: ['2024-05-30', '2024-06-20', true], pkg: PKG('linux-image', 'os', '6.7.3') }),
  c('CVE-2023-4863', 'libwebp Heap Buffer Overflow', 8.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', '2023-09-12', 'Google', 'libwebp', 0.7, 'lcs', { kev: ['2023-09-13', '2023-10-04'], pkg: PKG('libwebp', 'os', '1.3.2') }),
  c('CVE-2023-7024', 'Google Chrome WebRTC Heap Buffer Overflow', 8.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', '2023-12-21', 'Google', 'Chrome', 0.5, 's', { kev: ['2023-12-21', '2024-01-11'], fix: 'Update Google Chrome to the latest stable release' }),
  c('CVE-2023-5217', 'libvpx VP8 Encoding Heap Buffer Overflow', 8.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', '2023-09-28', 'Google', 'libvpx', 0.8, 's', { kev: ['2023-10-02', '2023-10-23'], fix: 'Update Google Chrome to the latest stable release' }),
  c('CVE-2024-9680', 'Mozilla Firefox Animation Timeline Use-After-Free', 9.8, NET, '2024-10-09', 'Mozilla', 'Firefox', 0.85, 's', { kev: ['2024-10-15', '2024-11-05'], fix: 'Update Mozilla Firefox to the latest release' }),
  c('CVE-2023-38831', 'RARLAB WinRAR Code Execution via Crafted Archive', 7.8, 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', '2023-08-23', 'RARLAB', 'WinRAR', 0.95, 's', { kev: ['2023-08-24', '2023-09-14'], fix: 'Upgrade WinRAR to 6.23 or later' }),
  // Microsoft
  c('CVE-2021-34527', 'Windows Print Spooler Remote Code Execution (PrintNightmare)', 8.8, AUTH, '2021-07-02', 'Microsoft', 'Windows Print Spooler', 0.97, 'w', { kev: ['2021-11-03', '2021-07-20', true], fix: MS_FIX }),
  c('CVE-2022-30190', 'Microsoft Support Diagnostic Tool Remote Code Execution (Follina)', 7.8, 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', '2022-06-01', 'Microsoft', 'MSDT', 0.95, 's', { kev: ['2022-06-14', '2022-07-05'], fix: MS_FIX }),
  c('CVE-2017-0144', 'Windows SMBv1 Remote Code Execution (EternalBlue)', 8.1, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', '2017-03-16', 'Microsoft', 'Windows SMB', 0.97, 'w', { kev: ['2021-11-03', '2022-05-03', true], fix: MS_FIX }),
  c('CVE-2020-0796', 'Windows SMBv3 Compression Remote Code Execution (SMBGhost)', 10.0, NETS, '2020-03-12', 'Microsoft', 'Windows SMB', 0.97, 'w', { kev: ['2021-11-03', '2022-05-03'], fix: MS_FIX }),
  c('CVE-2020-1472', 'Netlogon Elevation of Privilege (Zerologon)', 10.0, NETS, '2020-08-17', 'Microsoft', 'Netlogon', 0.97, 'v', { kev: ['2021-11-03', '2021-11-17', true], fix: MS_FIX }),
  c('CVE-2019-0708', 'Remote Desktop Services Remote Code Execution (BlueKeep)', 9.8, NET, '2019-05-16', 'Microsoft', 'Remote Desktop Services', 0.97, 'w', { kev: ['2021-11-03', '2022-05-03'], fix: MS_FIX }),
  c('CVE-2021-26855', 'Microsoft Exchange Server SSRF (ProxyLogon)', 9.8, NET, '2021-03-03', 'Microsoft', 'Exchange Server', 0.97, 'm', { kev: ['2021-11-03', '2021-04-16', true], fix: 'Install the latest Microsoft Exchange Server cumulative and security update' }),
  c('CVE-2021-34473', 'Microsoft Exchange Server Remote Code Execution (ProxyShell)', 9.8, NET, '2021-07-14', 'Microsoft', 'Exchange Server', 0.97, 'm', { kev: ['2021-11-03', '2021-11-17', true], fix: 'Install the latest Microsoft Exchange Server cumulative and security update' }),
  c('CVE-2021-34523', 'Microsoft Exchange Server Elevation of Privilege (ProxyShell)', 9.8, NET, '2021-07-14', 'Microsoft', 'Exchange Server', 0.97, 'm', { kev: ['2021-11-03', '2021-11-17', true], fix: 'Install the latest Microsoft Exchange Server cumulative and security update' }),
  c('CVE-2021-31207', 'Microsoft Exchange Server Security Feature Bypass (ProxyShell)', 7.2, 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H', '2021-05-11', 'Microsoft', 'Exchange Server', 0.97, 'm', { kev: ['2021-11-03', '2021-11-17', true], fix: 'Install the latest Microsoft Exchange Server cumulative and security update' }),
  c('CVE-2022-41040', 'Microsoft Exchange Server SSRF (ProxyNotShell)', 8.8, AUTH, '2022-10-03', 'Microsoft', 'Exchange Server', 0.97, 'm', { kev: ['2022-09-30', '2022-10-21'], fix: 'Install the latest Microsoft Exchange Server cumulative and security update' }),
  c('CVE-2022-41082', 'Microsoft Exchange Server Remote Code Execution (ProxyNotShell)', 8.8, AUTH, '2022-10-03', 'Microsoft', 'Exchange Server', 0.97, 'm', { kev: ['2022-09-30', '2022-10-21'], fix: 'Install the latest Microsoft Exchange Server cumulative and security update' }),
  c('CVE-2023-23397', 'Microsoft Outlook Elevation of Privilege', 9.8, NET, '2023-03-14', 'Microsoft', 'Outlook', 0.94, 's', { kev: ['2023-03-14', '2023-04-04'], fix: MS_FIX }),
  c('CVE-2021-40444', 'Microsoft MSHTML Remote Code Execution', 8.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', '2021-09-15', 'Microsoft', 'MSHTML', 0.97, 's', { kev: ['2021-11-03', '2021-11-17', true], fix: MS_FIX }),
  c('CVE-2017-11882', 'Microsoft Office Equation Editor Memory Corruption', 7.8, 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', '2017-11-14', 'Microsoft', 'Office', 0.97, 's', { kev: ['2021-11-03', '2022-05-03'], fix: MS_FIX }),
  c('CVE-2023-36884', 'Microsoft Office and Windows HTML Remote Code Execution', 8.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', '2023-07-11', 'Microsoft', 'Office', 0.9, 's', { kev: ['2023-07-17', '2023-08-07'], fix: MS_FIX }),
  c('CVE-2023-36025', 'Windows SmartScreen Security Feature Bypass', 8.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', '2023-11-14', 'Microsoft', 'Windows SmartScreen', 0.9, 's', { kev: ['2023-11-14', '2023-12-05'], fix: MS_FIX }),
  c('CVE-2024-21412', 'Internet Shortcut Files Security Feature Bypass', 8.1, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H', '2024-02-13', 'Microsoft', 'Windows SmartScreen', 0.9, 's', { kev: ['2024-02-13', '2024-03-05'], fix: MS_FIX }),
  c('CVE-2023-28252', 'Windows Common Log File System Driver Elevation of Privilege', 7.8, LPE, '2023-04-11', 'Microsoft', 'Windows CLFS', 0.9, 'w', { kev: ['2023-04-11', '2023-05-02', true], fix: MS_FIX }),
  c('CVE-2022-26923', 'Active Directory Certificate Services Elevation of Privilege (Certifried)', 8.8, AUTH, '2022-05-10', 'Microsoft', 'Active Directory Certificate Services', 0.6, 'v', { fix: MS_FIX }),
  c('CVE-2024-38063', 'Windows TCP/IP IPv6 Remote Code Execution', 9.8, NET, '2024-08-13', 'Microsoft', 'Windows TCP/IP', 0.12, 'w', { fix: MS_FIX }),
  // VMware and infrastructure
  c('CVE-2021-21972', 'VMware vCenter Server vSphere Client Remote Code Execution', 9.8, NET, '2021-02-24', 'VMware', 'vCenter Server', 0.97, 'v', { kev: ['2021-11-03', '2021-11-17'], fix: 'Apply the VMware vCenter Server security patch' }),
  c('CVE-2021-21974', 'VMware ESXi OpenSLP Heap Overflow', 8.8, 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', '2021-02-24', 'VMware', 'ESXi', 0.97, 'v', { kev: ['2023-02-08', '2023-03-01', true], fix: 'Apply the VMware ESXi security patch' }),
  c('CVE-2022-22954', 'VMware Workspace ONE Access Server-Side Template Injection', 9.8, NET, '2022-04-11', 'VMware', 'Workspace ONE Access', 0.97, 'v', { kev: ['2022-04-14', '2022-05-05'], fix: 'Apply the VMware Workspace ONE Access security patch' }),
  c('CVE-2019-2725', 'Oracle WebLogic Server Deserialization Remote Code Execution', 9.8, NET, '2019-04-26', 'Oracle', 'WebLogic Server', 0.97, 'a', { kev: ['2021-11-03', '2021-11-17'], fix: 'Apply the latest Oracle Critical Patch Update for WebLogic Server' }),
  c('CVE-2020-14882', 'Oracle WebLogic Server Console Remote Code Execution', 9.8, NET, '2020-10-21', 'Oracle', 'WebLogic Server', 0.97, 'a', { kev: ['2021-11-03', '2021-11-17'], fix: 'Apply the latest Oracle Critical Patch Update for WebLogic Server' }),
  // Remote access and transport
  c('CVE-2024-6387', 'OpenSSH Signal Handler Race Condition Remote Code Execution (regreSSHion)', 8.1, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', '2024-07-01', 'OpenBSD', 'OpenSSH', 0.35, 'l', { pkg: PKG('openssh-server', 'os', '9.8p1') }),
  c('CVE-2024-3094', 'XZ Utils Malicious Backdoor in liblzma', 10.0, NETS, '2024-03-29', 'Tukaani', 'XZ Utils', 0.1, 'l', { pkg: PKG('xz-utils', 'os', '5.4.6'), exploit: true }),
  c('CVE-2023-44487', 'HTTP/2 Rapid Reset Denial of Service', 7.5, DOS, '2023-10-10', 'IETF', 'HTTP/2', 0.9, 'alc', { kev: ['2023-10-10', '2023-10-31'], pkg: PKG('nghttp2', 'os', '1.57.0') }),
  c('CVE-2024-27316', 'Apache HTTP Server HTTP/2 CONTINUATION Frame Denial of Service', 7.5, DOS, '2024-04-04', 'Apache', 'HTTP Server', 0.3, 'al', { pkg: PKG('httpd', 'os', '2.4.59') }),
  c('CVE-2023-25690', 'Apache HTTP Server mod_proxy HTTP Request Smuggling', 9.8, NET, '2023-03-07', 'Apache', 'HTTP Server', 0.4, 'al', { pkg: PKG('httpd', 'os', '2.4.56') }),
  c('CVE-2022-31813', 'Apache HTTP Server X-Forwarded-For Header Bypass', 9.8, NET, '2022-06-09', 'Apache', 'HTTP Server', 0.2, 'al', { pkg: PKG('httpd', 'os', '2.4.54') }),
  c('CVE-2023-38408', 'OpenSSH ssh-agent PKCS#11 Remote Code Execution', 9.8, NET, '2023-07-20', 'OpenBSD', 'OpenSSH', 0.1, 'l', { pkg: PKG('openssh-server', 'os', '9.8p1') }),
  c('CVE-2023-48795', 'SSH Terrapin Prefix Truncation Attack', 5.9, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N', '2023-12-18', 'OpenBSD', 'OpenSSH', 0.3, 'lx', { pkg: PKG('openssh-server', 'os', '9.8p1') }),
  c('CVE-2023-51385', 'OpenSSH ProxyCommand Shell Metacharacter Injection', 6.5, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:L', '2023-12-18', 'OpenBSD', 'OpenSSH', 0.05, 'l', { pkg: PKG('openssh-server', 'os', '9.8p1') }),
  c('CVE-2018-15473', 'OpenSSH Username Enumeration', 5.3, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', '2018-08-17', 'OpenBSD', 'OpenSSH', 0.9, 'l', { pkg: PKG('openssh-server', 'os', '7.8p1') }),
  c('CVE-2008-5161', 'SSH Server CBC Mode Ciphers Enabled', 3.7, LOWAV, '2008-11-19', 'IETF', 'SSH', 0.01, 'lx', { fix: 'Disable CBC mode ciphers in the SSH server configuration' }),
  c('CVE-2016-2183', 'Birthday Attacks on 64-bit Block Ciphers (SWEET32)', 7.5, CONF, '2016-09-01', 'OpenSSL', 'TLS', 0.1, 'x', { fix: 'Disable 3DES and other 64-bit block ciphers in TLS configuration' }),
  c('CVE-2015-4000', 'TLS Diffie-Hellman Export Ciphers Weakness (Logjam)', 3.7, LOWAV, '2015-05-21', 'IETF', 'TLS', 0.2, 'x', { fix: 'Disable export cipher suites and use 2048-bit or larger DH parameters' }),
  c('CVE-2014-3566', 'SSL 3.0 Padding Oracle (POODLE)', 3.4, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N', '2014-10-15', 'IETF', 'SSL', 0.2, 'x', { fix: 'Disable SSL 3.0 and require TLS 1.2 or later' }),
  c('CVE-2013-2566', 'RC4 Cipher Suite Biases in TLS', 5.9, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N', '2013-03-15', 'IETF', 'TLS', 0.05, 'x', { fix: 'Disable RC4 cipher suites in TLS configuration' }),
  // OpenSSL and curl
  c('CVE-2022-3602', 'OpenSSL X.509 Email Address Buffer Overflow', 7.5, DOS, '2022-11-01', 'OpenSSL', 'OpenSSL', 0.1, 'lc', { pkg: PKG('openssl', 'os', '3.0.7') }),
  c('CVE-2022-3786', 'OpenSSL X.509 Email Address Variable Length Buffer Overflow', 7.5, DOS, '2022-11-01', 'OpenSSL', 'OpenSSL', 0.1, 'lc', { pkg: PKG('openssl', 'os', '3.0.7') }),
  c('CVE-2023-0286', 'OpenSSL X.400 Address Type Confusion', 7.4, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:H', '2023-02-08', 'OpenSSL', 'OpenSSL', 0.1, 'lc', { pkg: PKG('openssl', 'os', '3.0.8') }),
  c('CVE-2023-0215', 'OpenSSL BIO_new_NDEF Use-After-Free', 7.5, DOS, '2023-02-08', 'OpenSSL', 'OpenSSL', 0.02, 'lc', { pkg: PKG('openssl', 'os', '3.0.8') }),
  c('CVE-2022-0778', 'OpenSSL BN_mod_sqrt Infinite Loop', 7.5, DOS, '2022-03-15', 'OpenSSL', 'OpenSSL', 0.6, 'lc', { pkg: PKG('openssl', 'os', '1.1.1n') }),
  c('CVE-2022-2068', 'OpenSSL c_rehash Script Command Injection', 9.8, NET, '2022-06-21', 'OpenSSL', 'OpenSSL', 0.02, 'lc', { pkg: PKG('openssl', 'os', '3.0.5') }),
  c('CVE-2024-0727', 'OpenSSL PKCS12 Parsing NULL Pointer Dereference', 5.5, 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H', '2024-01-26', 'OpenSSL', 'OpenSSL', 0.01, 'lc', { pkg: PKG('openssl', 'os', '3.0.13') }),
  c('CVE-2023-5678', 'OpenSSL Excessive Time Checking DH Keys', 5.3, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', '2023-11-06', 'OpenSSL', 'OpenSSL', 0.01, 'lc', { pkg: PKG('openssl', 'os', '3.0.13') }),
  c('CVE-2020-1971', 'OpenSSL EDIPARTYNAME NULL Pointer Dereference', 5.9, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H', '2020-12-08', 'OpenSSL', 'OpenSSL', 0.3, 'lc', { pkg: PKG('openssl', 'os', '1.1.1i') }),
  c('CVE-2023-38545', 'curl SOCKS5 Heap Buffer Overflow', 9.8, NET, '2023-10-11', 'curl', 'curl', 0.05, 'lcs', { pkg: PKG('curl', 'os', '8.4.0') }),
  c('CVE-2023-38546', 'curl Cookie Injection with None File', 3.7, LOWAV, '2023-10-11', 'curl', 'curl', 0.01, 'lc', { pkg: PKG('curl', 'os', '8.4.0') }),
  c('CVE-2022-32221', 'curl POST Following PUT Confusion', 9.8, NET, '2022-12-05', 'curl', 'curl', 0.03, 'lc', { pkg: PKG('curl', 'os', '7.86.0') }),
  c('CVE-2023-23914', 'curl HSTS Ignored on Multiple Requests', 9.1, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', '2023-02-23', 'curl', 'curl', 0.02, 'lc', { pkg: PKG('curl', 'os', '7.88.0') }),
  c('CVE-2024-2398', 'curl HTTP/2 Push Headers Memory Leak', 8.6, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H', '2024-03-27', 'curl', 'curl', 0.01, 'lc', { pkg: PKG('curl', 'os', '8.7.0') }),
  c('CVE-2024-2004', 'curl Usage of Disabled Protocol', 3.5, 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N', '2024-03-27', 'curl', 'curl', 0.01, 'lc', { pkg: PKG('curl', 'os', '8.7.0') }),
  c('CVE-2023-4911', 'GNU C Library Dynamic Loader Buffer Overflow (Looney Tunables)', 7.8, LPE, '2023-10-03', 'GNU', 'glibc', 0.45, 'lc', { pkg: PKG('libc6', 'os', '2.38-3'), exploit: true }),
  // Web servers and runtimes
  c('CVE-2021-23017', 'nginx DNS Resolver Off-by-One Heap Write', 7.7, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:L/A:H', '2021-06-01', 'F5', 'nginx', 0.1, 'al', { pkg: PKG('nginx', 'os', '1.20.1') }),
  c('CVE-2022-41741', 'nginx ngx_http_mp4_module Memory Corruption', 7.8, LPE, '2022-10-19', 'F5', 'nginx', 0.02, 'al', { pkg: PKG('nginx', 'os', '1.23.2') }),
  c('CVE-2023-24329', 'Python urllib.parse Blocklist Bypass', 7.5, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N', '2023-02-17', 'Python', 'CPython', 0.1, 'lc', { pkg: PKG('python3.11', 'os', '3.11.4') }),
  c('CVE-2021-3177', 'Python ctypes Buffer Overflow in PyCArg_repr', 9.8, NET, '2021-01-19', 'Python', 'CPython', 0.05, 'lc', { pkg: PKG('python3.9', 'os', '3.9.2') }),
  c('CVE-2023-39325', 'Go net/http HTTP/2 Rapid Reset Denial of Service', 7.5, DOS, '2023-10-11', 'Go', 'net/http', 0.1, 'c', { pkg: PKG('golang', 'go', '1.21.3') }),
  c('CVE-2023-45288', 'Go HTTP/2 CONTINUATION Flood Denial of Service', 7.5, DOS, '2024-04-04', 'Go', 'x/net', 0.1, 'c', { pkg: PKG('golang.org/x/net', 'go', '0.23.0') }),
  c('CVE-2024-24790', 'Go net/netip IPv4-Mapped IPv6 Address Handling', 9.8, NET, '2024-06-05', 'Go', 'net/netip', 0.02, 'c', { pkg: PKG('golang', 'go', '1.22.4') }),
  c('CVE-2022-21698', 'Prometheus client_golang Denial of Service via Cardinality', 7.5, DOS, '2022-02-15', 'Prometheus', 'client_golang', 0.01, 'c', { pkg: PKG('github.com/prometheus/client_golang', 'go', '1.11.1') }),
  c('CVE-2024-21626', 'runc Container Breakout via Leaked File Descriptor', 8.6, 'CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H', '2024-01-31', 'Open Containers', 'runc', 0.3, 'c', { pkg: PKG('runc', 'os', '1.1.12') }),
  c('CVE-2022-0492', 'Linux Kernel cgroups release_agent Container Escape', 7.8, LPE, '2022-03-03', 'Linux', 'Linux Kernel', 0.3, 'c', { pkg: PKG('linux-image', 'os', '5.16.12') }),
  // Databases
  c('CVE-2023-5869', 'PostgreSQL Integer Overflow in Array Modification', 8.8, AUTH, '2023-12-10', 'PostgreSQL', 'PostgreSQL', 0.02, 'd', { pkg: PKG('postgresql', 'os', '16.1') }),
  c('CVE-2024-0985', 'PostgreSQL Non-Owner REFRESH MATERIALIZED VIEW CONCURRENTLY Execution', 8.0, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H', '2024-02-08', 'PostgreSQL', 'PostgreSQL', 0.01, 'd', { pkg: PKG('postgresql', 'os', '16.2') }),
  c('CVE-2022-0543', 'Redis Lua Sandbox Escape (Debian Packaging)', 10.0, NETS, '2022-02-18', 'Redis', 'Redis', 0.97, 'd', { exploit: true, pkg: PKG('redis-server', 'os', '5:5.0.14') }),
  // JavaScript and Python packages
  c('CVE-2020-11022', 'jQuery Cross-Site Scripting in htmlPrefilter', 6.1, XSS, '2020-04-29', 'jQuery', 'jQuery', 0.05, 'ac', { pkg: PKG('jquery', 'npm', '3.5.0') }),
  c('CVE-2020-11023', 'jQuery Cross-Site Scripting via option Elements', 6.1, XSS, '2020-04-29', 'jQuery', 'jQuery', 0.04, 'ac', { pkg: PKG('jquery', 'npm', '3.5.0') }),
  c('CVE-2019-11358', 'jQuery Prototype Pollution in extend', 6.1, XSS, '2019-04-20', 'jQuery', 'jQuery', 0.03, 'ac', { pkg: PKG('jquery', 'npm', '3.4.0') }),
  c('CVE-2015-9251', 'jQuery Cross-Site Scripting via Cross-Domain Ajax', 6.1, XSS, '2018-01-18', 'jQuery', 'jQuery', 0.02, 'ac', { pkg: PKG('jquery', 'npm', '3.0.0') }),
  c('CVE-2021-23337', 'lodash Command Injection via Template', 7.2, 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H', '2021-02-15', 'lodash', 'lodash', 0.01, 'c', { pkg: PKG('lodash', 'npm', '4.17.21') }),
  c('CVE-2020-8203', 'lodash Prototype Pollution in zipObjectDeep', 7.4, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', '2020-07-15', 'lodash', 'lodash', 0.02, 'c', { pkg: PKG('lodash', 'npm', '4.17.21') }),
  c('CVE-2019-10744', 'lodash Prototype Pollution in defaultsDeep', 9.1, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H', '2019-07-26', 'lodash', 'lodash', 0.03, 'c', { pkg: PKG('lodash', 'npm', '4.17.21') }),
  c('CVE-2021-3749', 'axios Inefficient Regular Expression Complexity', 7.5, DOS, '2021-08-31', 'axios', 'axios', 0.01, 'c', { pkg: PKG('axios', 'npm', '0.21.2') }),
  c('CVE-2023-45857', 'axios Cross-Site Request Forgery Token Exposure', 6.5, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N', '2023-11-08', 'axios', 'axios', 0.01, 'c', { pkg: PKG('axios', 'npm', '1.6.0') }),
  c('CVE-2022-25883', 'semver Regular Expression Denial of Service', 5.3, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', '2023-06-21', 'semver', 'semver', 0.01, 'c', { pkg: PKG('semver', 'npm', '7.5.2') }),
  c('CVE-2021-3807', 'ansi-regex Inefficient Regular Expression Complexity', 7.5, DOS, '2021-09-17', 'ansi-regex', 'ansi-regex', 0.01, 'c', { pkg: PKG('ansi-regex', 'npm', '5.0.1') }),
  c('CVE-2022-0235', 'node-fetch Exposure of Sensitive Information to Unauthorized Actor', 6.1, XSS, '2022-01-16', 'node-fetch', 'node-fetch', 0.01, 'c', { pkg: PKG('node-fetch', 'npm', '2.6.7') }),
  c('CVE-2020-7598', 'minimist Prototype Pollution', 5.6, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L', '2020-03-11', 'minimist', 'minimist', 0.02, 'c', { pkg: PKG('minimist', 'npm', '1.2.6') }),
  c('CVE-2021-44906', 'minimist Prototype Pollution (Incomplete Fix)', 9.8, NET, '2022-03-17', 'minimist', 'minimist', 0.04, 'c', { pkg: PKG('minimist', 'npm', '1.2.6') }),
  c('CVE-2022-29078', 'ejs Server-Side Template Injection', 9.8, NET, '2022-04-25', 'ejs', 'ejs', 0.3, 'c', { pkg: PKG('ejs', 'npm', '3.1.7') }),
  c('CVE-2023-37920', 'certifi Removal of e-Tugra Root Certificates', 9.8, NET, '2023-07-25', 'certifi', 'certifi', 0.01, 'c', { pkg: PKG('certifi', 'pypi', '2023.7.22') }),
  c('CVE-2023-32681', 'Python requests Proxy-Authorization Header Leak', 6.1, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N', '2023-05-22', 'Python', 'requests', 0.01, 'c', { pkg: PKG('requests', 'pypi', '2.31.0') }),
  c('CVE-2023-43804', 'urllib3 Cookie Header Not Stripped on Cross-Origin Redirect', 8.1, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N', '2023-10-04', 'Python', 'urllib3', 0.01, 'c', { pkg: PKG('urllib3', 'pypi', '1.26.17') }),
  c('CVE-2021-33503', 'urllib3 Authority Regular Expression Denial of Service', 7.5, DOS, '2021-06-29', 'Python', 'urllib3', 0.01, 'c', { pkg: PKG('urllib3', 'pypi', '1.26.5') }),
  c('CVE-2023-30861', 'Flask Session Cookie Disclosure Behind Caching Proxy', 7.5, CONF, '2023-05-25', 'Pallets', 'Flask', 0.01, 'c', { pkg: PKG('flask', 'pypi', '2.3.2') }),
  c('CVE-2020-28493', 'Jinja2 Regular Expression Denial of Service', 5.3, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', '2021-02-01', 'Pallets', 'Jinja2', 0.01, 'c', { pkg: PKG('jinja2', 'pypi', '2.11.3') }),
  // Java libraries
  c('CVE-2022-42889', 'Apache Commons Text Variable Interpolation Remote Code Execution (Text4Shell)', 9.8, NET, '2022-10-13', 'Apache', 'Commons Text', 0.9, 'ac', { pkg: PKG('commons-text', 'maven', '1.10.0') }),
  c('CVE-2022-1471', 'SnakeYAML Constructor Deserialization Remote Code Execution', 9.8, NET, '2022-12-01', 'SnakeYAML', 'SnakeYAML', 0.2, 'ac', { pkg: PKG('snakeyaml', 'maven', '2.0') }),
  c('CVE-2022-42003', 'jackson-databind Resource Exhaustion with Deeply Nested Arrays', 7.5, DOS, '2022-10-02', 'FasterXML', 'jackson-databind', 0.01, 'ac', { pkg: PKG('jackson-databind', 'maven', '2.13.4.1') }),
  c('CVE-2022-25845', 'fastjson Deserialization of Untrusted Data', 8.1, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', '2022-06-10', 'Alibaba', 'fastjson', 0.5, 'ac', { pkg: PKG('fastjson', 'maven', '1.2.83') }),
];
