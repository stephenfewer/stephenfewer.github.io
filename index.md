---
layout: default
---

Stephen Fewer
=============

Summary
-------

I have spent over 25 years finding and exploiting vulnerabilities in software — from [smashing stacks in Netscape Navigator back in 1999](https://www.exploit-db.com/exploits/19692) to exploiting  [PostgreSQL](https://www.rapid7.com/blog/post/2025/02/13/cve-2025-1094-postgresql-psql-sql-injection-fixed/) in 2025 and [Microsoft SharePoint](https://www.rapid7.com/blog/post/ve-cve-2026-55040-microsoft-sharepoint-jwt-token-authentication-bypass-fixed/) in 2026. Along the way, I have discovered and disclosed 99 vulnerabilities across products from Microsoft, Adobe, Cisco, Oracle, JetBrains, Ivanti, Mozilla, F5, and many others, and competed at [Pwn2Own](https://en.wikipedia.org/wiki/Pwn2Own) five times — with successful entries in 2011, 2021, and 2025, and unsuccessful attempts in 2024 and 2026.

Beyond vulnerability research, I build tools for the security community. I created [Reflective DLL Injection](https://github.com/stephenfewer/ReflectiveDLLInjection), a memory-only library injection technique now widely used across the security industry, and [Relyze](https://www.relyze.com/), an interactive platform for disassembly, decompilation, and binary diffing.

I am based in Ireland and work effectively in remote environments across distributed teams and time zones.

Contact
-------

[LinkedIn](https://www.linkedin.com/in/stephenfewer) · [GitHub](https://github.com/stephenfewer) · [X](https://x.com/stephenfewer) · [BlueSky](https://bsky.app/profile/stephenfewer.bsky.social)

Awards
------

* [Pwn2Own 2025](https://www.zerodayinitiative.com/blog/2025/10/21/pwn2own-ireland-2025-day-one-results) - Successfully competed at Pwn2Own Ireland 2025, exploiting a Home Assistant Green smart home hub.
* [Pwn2Own 2021](https://www.zerodayinitiative.com/blog/2021/11/1/pwn2ownaustin) - Successfully competed at Pwn2Own Austin 2021, exploiting both a Cisco RV340 and Netgear R6700v3 network router.
* MSRC Top 100 - Awarded 30th in the Microsoft Security Response Centre (MSRC) Top 100 researchers for 2015.
* [Pwn2Own 2011](https://www.zdnet.com/article/pwn2own-2011-ie8-on-windows-7-hijacked-with-3-vulnerabilities/) - Successfully competed at Pwn2Own 2011, exploiting Microsoft Internet Explorer (IE) 8 on Windows 7 SP1.

Projects
--------
The following is a selection of publicly available software projects.

### Security Research Tools

* [**Grinder**](https://github.com/stephenfewer/grinder) - A system to automate the fuzzing of web browsers and the management of a large number of crashes.
* [**Reflective DLL Injection**](https://github.com/stephenfewer/ReflectiveDLLInjection) - A novel library injection technique for Windows (x86, x64, ARM) that loads a DLL entirely from memory into a host process. This technique has been widely adopted across the security industry.

### Reverse Engineering & Debugging

* [**Relyze**](https://www.relyze.com/) - An interactive software analysis platform for disassembly, decompilation, and binary diffing of native code.
* [**WonderLeak**](https://www.relyze.com/wonderleak.html) - A Windows allocation profiler for detecting memory leaks.
* [**OllySocketTrace**](https://github.com/stephenfewer/OllySocketTrace) - OllyDbg plugin to trace socket operations, recording all buffers sent and received.
* [**OllyHeapTrace**](https://github.com/stephenfewer/OllyHeapTrace) - OllyDbg plugin to trace heap operations including allocations, frees, and reallocations across multiple heaps.
* [**OllyCallTrace**](https://github.com/stephenfewer/OllyCallTrace) - OllyDbg plugin to trace call chains for debugging stack overflows and plotting execution flow.

### Systems Programming

* [**NoNameOS**](https://github.com/stephenfewer/NoNameOS) - A minimal x86 operating system featuring virtual memory management, a file system, and fully pre-emptive multitasking.

Vulnerabilities
---------------
The following 99 publicly disclosed vulnerabilities were discovered through original research.

|Date|CVE|Title|
|-|-|-|
|30 Nov 2026|CVE-2026-125958|[N-able N-central privilege escalation via unsigned upgrade packages](https://www.rapid7.com/blog/post/ve-cve-2026-125958-n-able-n-central-privilege-escalation-via-unsigned-upgrade-packages/)|
|18 Nov 2026|CVE-2026-123007|[NGINX HTTP/2 Integer Underflow Remote Code Execution](https://www.rapid7.com/blog/post/ve-cve-2026-123007-critical-nginx-http-2-integer-underflow-leads-to-rce-fixed/)|
|8 Sept 2026|CVE-2026-86207|[N-able N-central authentication bypass](https://www.rapid7.com/blog/post/ve-cve-2026-86206-cve-2026-86207-n-able-n-central-authentication-bypass-fixed/)|
|8 Sept 2026|CVE-2026-86206|[N-able N-central access control bypass](https://www.rapid7.com/blog/post/ve-cve-2026-86206-cve-2026-86207-n-able-n-central-authentication-bypass-fixed/)|
|12 Aug 2026|ZDI-26-561|[Home Assistant Green go2rtc Command Injection Remote Code Execution](https://www.zerodayinitiative.com/advisories/ZDI-26-561/)|
|12 Aug 2026|CVE-2026-91131|[Home Assistant Green Simple Service Discovery Protocol Server-Side Request Forgery](https://www.zerodayinitiative.com/advisories/ZDI-26-563/)|
|11 Aug 2026|CVE-2026-63520|[Microsoft SharePoint Remote Code Execution](https://www.rapid7.com/blog/post/etr-cve-2026-63520-microsoft-sharepoint-remote-code-execution-fixed/)|
|14 July 2026|CVE-2026-55040|[Microsoft SharePoint JWT Authentication Bypass](https://www.rapid7.com/blog/post/ve-cve-2026-55040-microsoft-sharepoint-jwt-token-authentication-bypass-fixed/)|
|01 June 2026|CVE-2026-0826|[Critical unauthenticated stack buffer overflow in HP Poly VVX and Trio VoIP Phones](https://www.rapid7.com/blog/post/ve-cve-2026-0826-critical-unauthenticated-stack-buffer-overflow-hp-poly-vvx-trio-voip-phones-fixed/)|
|14 May 2026|CVE-2026-20182|[Critical authentication bypass in Cisco Catalyst SD-WAN Controller](https://www.rapid7.com/blog/post/ve-cve-2026-20182-critical-authentication-bypass-cisco-catalyst-sd-wan-controller-fixed/)|
|18 Feb 2026|CVE-2026-2329|[Critical unauthenticated stack buffer overflow in Grandstream GXP1600 VoIP phones](https://www.rapid7.com/blog/post/ve-cve-2026-2329-critical-unauthenticated-stack-buffer-overflow-in-grandstream-gxp1600-voip-phones-fixed/)|
|25 June 2025|CVE-2024-51977|[Multiple Brother Printers - Unauthenticated info leak](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)|
|25 June 2025|CVE-2024-51978|[Multiple Brother Printers - Critical authentication bypass](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)|
|25 June 2025|CVE-2024-51979|[Multiple Brother Printers - Authenticated stack based buffer overflow](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)|
|25 June 2025|CVE-2024-51980|[Multiple Brother Printers - Unauthenticated SSRF via WS-Addressing ReplyTo](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)|
|25 June 2025|CVE-2024-51981|[Multiple Brother Printers - Unauthenticated SSRF via WS-Eventing](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)|
|25 June 2025|CVE-2024-51982|[Multiple Brother Printers - Unauthenticated Denial of Service via PJL](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)|
|25 June 2025|CVE-2024-51983|[Multiple Brother Printers - Unauthenticated Denial of Service via SOAP](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)|
|25 June 2025|CVE-2024-51984|[Multiple Brother Printers - Authenticated Pass Back Attack](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)|
|13 Feb 2025|CVE-2025-1094|[PostgreSQL psql SQL injection](https://www.rapid7.com/blog/post/2025/02/13/cve-2025-1094-postgresql-psql-sql-injection-fixed/)|
|03 Dec 2024|CVE-2024-52544|[Lorex 2K Indoor Wi-Fi Security Camera - Stack buffer overflow](https://www.rapid7.com/blog/post/2024/12/03/lorex-2k-indoor-wi-fi-security-camera-multiple-vulnerabilities-fixed/)|
|03 Dec 2024|CVE-2024-52545|[Lorex 2K Indoor Wi-Fi Security Camera - Out of bounds heap read](https://www.rapid7.com/blog/post/2024/12/03/lorex-2k-indoor-wi-fi-security-camera-multiple-vulnerabilities-fixed/)|
|03 Dec 2024|CVE-2024-52546|[Lorex 2K Indoor Wi-Fi Security Camera - Null pointer dereference](https://www.rapid7.com/blog/post/2024/12/03/lorex-2k-indoor-wi-fi-security-camera-multiple-vulnerabilities-fixed/)|
|03 Dec 2024|CVE-2024-52547|[Lorex 2K Indoor Wi-Fi Security Camera - Stack buffer overflow](https://www.rapid7.com/blog/post/2024/12/03/lorex-2k-indoor-wi-fi-security-camera-multiple-vulnerabilities-fixed/)|
|03 Dec 2024|CVE-2024-52548|[Lorex 2K Indoor Wi-Fi Security Camera - Code signing bypass](https://www.rapid7.com/blog/post/2024/12/03/lorex-2k-indoor-wi-fi-security-camera-multiple-vulnerabilities-fixed/)|
|04 Mar 2024|CVE-2024-27199|[JetBrains TeamCity High Severity Authentication Bypass](https://www.rapid7.com/blog/post/2024/03/04/etr-cve-2024-27198-and-cve-2024-27199-jetbrains-teamcity-multiple-authentication-bypass-vulnerabilities-fixed/)|
|04 Mar 2024|CVE-2024-27198|[JetBrains TeamCity Critical Severity Authentication Bypass](https://www.rapid7.com/blog/post/2024/03/04/etr-cve-2024-27198-and-cve-2024-27199-jetbrains-teamcity-multiple-authentication-bypass-vulnerabilities-fixed/)|
|13 Feb 2024|CVE-2023-47218|[QNAP QTS and QuTS Hero Unauthenticated Command Injection](https://www.rapid7.com/blog/post/2024/02/13/cve-2023-47218-qnap-qts-and-quts-hero-unauthenticated-command-injection-fixed/)|
|02 Aug 2023|CVE-2023-35082|[Ivanti Endpoint Manager Mobile (EPMM) and MobileIron Core Unauthenticated API Access](https://www.rapid7.com/blog/post/2023/08/02/cve-2023-35082-mobileiron-core-unauthenticated-api-access-vulnerability/)|
|19 July 2023|CVE-2023-38205|[Adobe ColdFusion Access Control Bypass (Patch Bypass)](https://www.rapid7.com/blog/post/2023/07/19/cve-2023-38205-adobe-coldfusion-access-control-bypass-fixed/)|
|11 July 2023|CVE-2023-29298|[Adobe ColdFusion Access Control Bypass](https://www.rapid7.com/blog/post/2023/07/11/cve-2023-29298-adobe-coldfusion-access-control-bypass/)|
|17 Mar 2022|CVE-2022-27643|[NETGEAR R6700v3 upnpd Buffer Overflow Remote Code Execution Vulnerability](https://www.zerodayinitiative.com/advisories/ZDI-22-519/)|
|03 Jan 2022|CVE-2022-20712|[Cisco Small Business RV Series Routers Upload Module Remote Code Execution Vulnerability](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-smb-mult-vuln-KA9PK6D)|
|03 Jan 2022|CVE-2022-20707|[Cisco RV340, RV340W, RV345, and RV345P Dual WAN Gigabit VPN Routers Command Injection Vulnerabilities](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-smb-mult-vuln-KA9PK6D)|
|03 Jan 2022|CVE-2022-20705|[Cisco Small Business RV Series Routers Improper Session Management Vulnerability](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-smb-mult-vuln-KA9PK6D)|
|03 Jan 2022|CVE-2022-20700|[Cisco Small Business RV Series Routers Privilege Escalation Vulnerabilities](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-smb-mult-vuln-KA9PK6D)|
|08 Sept 2020|CVE-2020-16854|[Microsoft Windows Kernel Information Disclosure Vulnerability](https://portal.msrc.microsoft.com/en-us/security-guidance/advisory/CVE-2020-16854)|
|19 Mar 2019|CVE-2019-9802|[Mozilla Firefox Chrome process information leak](https://www.mozilla.org/en-US/security/advisories/mfsa2019-07/#CVE-2019-9802)|
|23 Jan 2018|CVE-2018-5090|[Mozilla Firefox ParamTraits nsAString Deserialization - Integer Overflow](https://bugzilla.mozilla.org/show_bug.cgi?id=1412313)|
|23 Jan 2018|CVE-2018-5090|[Mozilla Firefox PluginModuleChromeParent::AnswerGetFileName - Grant Arbitrary File Read Access.](https://bugzilla.mozilla.org/show_bug.cgi?id=1411631)|
|23 Jan 2018|CVE-2018-5090|[Mozilla Firefox PluginModuleChromeParent::AnswerGetFileName - Heap Buffer Overflow](https://bugzilla.mozilla.org/show_bug.cgi?id=1410140)|
|08 Aug 2017|CVE-2017-7804|[Mozilla Firefox Memory protection bypass through WindowsDllDetourPatcher](https://www.mozilla.org/en-US/security/advisories/mfsa2017-19/#CVE-2017-7804)|
|10 Feb 2015|CVE-2015-0046|[Microsoft Internet Explorer Type Confusion Info Disclosure Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-15-028/)|
|10 June 2014|CVE-2014-1775|[Microsoft Internet Explorer CPeerFactoryUrlMap Use After Free Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-14-175/)|
|10 June 2014|CVE-2014-2772|[Microsoft Internet Explorer textContent Heap Buffer Overflow Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-14-185/)|
|12 Nov 2013|CVE-2013-3911|[Microsoft Internet Explorer Memory Corruption Vulnerability](https://technet.microsoft.com/en-us/security/bulletin/MS13-088)|
|11 June 2013|CVE-2013-3119|[Microsoft Internet Explorer Memory Corruption Vulnerability](https://technet.microsoft.com/en-us/security/bulletin/ms13-047)|
|14 May 2013|CVE-2013-1312|[Microsoft Internet Explorer CDOMTextNode Use After Free Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-13-103/)|
|12 Mar 2013|CVE-2013-0090|[Microsoft Internet Explorer CCaret Use After Free Vulnerability](http://technet.microsoft.com/en-us/security/bulletin/MS13-021)|
|12 Feb 2013|CVE-2013-0029|[Microsoft Internet Explorer CHTML Use After Free Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-13-030/)|
|12 Feb 2013|CVE-2013-0020|[Microsoft Internet Explorer CMarkup Use After Free Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-13-029/)|
|21 Sept 2012|CVE-2012-2548|[Microsoft Internet Explorer Layout Remote Code Execution Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-13-007/)|
|21 Sept 2012|CVE-2012-2548|[Microsoft Internet Explorer 9 CTreeNode Remote Code Execution Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-12-200/)|
|14 Feb 2012|CVE-2012-0011|[Microsoft Internet Explorer HTML Layout Remote Code Execution Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-12-035/)|
|14 Feb 2012|CVE-2012-0155|[Microsoft Internet Explorer VML Remote Code Execution Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-12-036/)|
|09 Aug 2011|CVE-2011-1964|[Microsoft Internet Explorer 9 STYLE Object Parsing Remote Code Execution Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-11-248/)|
|09 Aug 2011|CVE-2011-1347|[Microsoft Internet Explorer Protected Mode Bypass Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-11-249/)|
|18 July 2011|CVE-2011-1741|[EMC Documentum eRoom Indexing Server Remote Code Execution Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-11-236/)|
|14 June 2011|CVE-2011-1346|[Microsoft Internet Explorer Uninitialized Variable Information Leak Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-11-198/)|
|08 June 2011|CVE-2011-0817|[Oracle Java IE Browser Plugin Corrupted Window Procedure Hook Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-11-182/)|
|12 April 2011|CVE-2011-1345|[Microsoft Internet Explorer Event Handler Type Confusion Use After Free Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-11-119/)|
|04 April 2011|CVE-2011-0994|[Novell File Reporter Agent XML Parser Stack Buffer Overflow Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-11-116/)|
|31 Jan 2011|CVE-2011-0276|[HP OpenView Performance Insight Server Backdoor Account Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-11-034/)|
|14 Dec 2010|CVE-2010-3345|[Microsoft Internet Explorer Select Element Use After Free Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-10-288/)|
|13 Oct 2010|CVE-2010-3552|[Oracle Java IE Browser Plugin Stack Buffer Overflow Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-10-206/)|
|06 Oct 2010||[Novell iManager File Upload Remote Code Execution Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-10-190/)|
|29 Sept 2010||[IBM Tivoli Storage Manager FastBack Stack Buffer Overflow Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-10-182/)|
|21 July 2010|CVE-2010-2773|[Novell Teaming Arbitrary File Upload Remote Code Execution Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-10-136/)|
|21 June 2010|CVE-2010-0284|[Novell Access Manager File Upload Remote Code Execution Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-10-112/)|
|01 June 2010||[Novell ZENworks Preboot Service Stack Buffer Overflow Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-10-090/)|
|23 April 2010||[Novell ZENworks UploadServlet Remote Code Execution Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-10-078/)|
|05 April 2010|CVE-2010-0838|[Sun Java CMM readMabCurveData Stack Buffer Overflow Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-10-061/)|
|23 Feb 2010|CVE-2010-0620|[EMC HomeBase Arbitrary File Upload Remote Code Execution Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-10-020/)|
|08 Dec 2009|CVE-2009-3844|[HP Application Recovery Manager Stack Buffer Overflow Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-09-091/)|
|20 Nov 2009|CVE-2009-3843|[HP Operations Manager Backdoor Account Code Execution Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-09-085/)|
|28 Oct 2009||[EMC & OpenText Hummingbird STR Service Stack Overflow Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-09-074/)|
|23 Sept 2009|CVE-2009-3068|[Adobe RoboHelp Server Arbitrary File Upload and Execute Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-09-066/)|
|22 July 2009||[Akamai Download Manager Stack Buffer Overflow Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=813)|
|21 July 2009||[Novell Privileged User Manager Remote DLL Injection Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-09-046/)|
|28 April 2009||[TIBCO SmartSockets Stack Buffer Overflow Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=785)|
|14 Oct 2008|CVE-2008-3466|[Microsoft Host Integration Server Command Execution Vulnerability](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2008/ms08-059)|
|14 Sept 2008|CVE-2008-3684|[EMC ApplicationXtender Server Admin Agent Heap Overflow Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-08-096)|
|14 Sept 2008|CVE-2008-3685|[EMC ApplicationXtender Server Admin Agent File Upload Vulnerability](http://www.zerodayinitiative.com/advisories/ZDI-08-095)|
|04 Jun 2008||[VMware Tools HGFS Local Privilege Escalation Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=712)|
|27 May 2008||[EMC AlphaStor Server Agent Multiple Buffer Overflow Vulnerabilities](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=702)|
|27 May 2008||[EMC AlphaStor Library Manager Command Execution Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=703)|
|10 Apr 2008||[EMC DiskXtender Authentication Bypass Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=683)|
|10 Apr 2008||[EMC DiskXtender File System Manager Buffer Overflow Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=684)|
|10 Apr 2008||[EMC DiskXtender MediaStor Format String Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=685)|
|19 Feb 2008||[EMC RepliStor Multiple Heap Overflow Vulnerabilities](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=664)|
|09 Jan 2008||[Novell NetWare Client Local Privilege Escalation Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=637)|
|07 Jan 2008||[Motorola netOctopus Agent Privilege Escalation Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=636)|
|24 Dec 2007||[Novell ZENworks ESM Client Local Privilege Escalation Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=635)|
|12 Nov 2007||[Novell NetWare Client Privilege Escalation Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=626)|
|06 Nov 2007||[Microsoft DebugView Privilege Escalation Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=621)|
|10 Oct 2007||[Kaspersky Web Scanner ActiveX Format String Vulnerability](http://labs.idefense.com/intelligence/vulnerabilities/display.php?id=606)|
|10 Aug 2007|CVE-2007-4335|[Qbik WinGate Remote Denial of Service Vulnerability](http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2007-4335)|
|04 Jan 2000|CVE-2000-0049|[NullSoft Winamp 2.10 Playlist Stack Buffer Overflow](https://seclists.org/bugtraq/2000/Jan/117)|
|22 Dec 1999||[Netscape Navigator/Communicator 4.5 Preference File Stack Buffer Overflow](https://www.exploit-db.com/exploits/19692)
