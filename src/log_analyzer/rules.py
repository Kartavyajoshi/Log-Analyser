"""Detection rule catalog.

Rules live here rather than inside the analyzer so that the detection logic can
be reviewed, extended, and tested as a single artifact.

Two policies matter for honesty:

* **MITRE ATT&CK mappings are attached only where the matched evidence actually
  supports the technique**, and every mapping carries a short statement of why
  it applies. Techniques are never attached for flavour. A rule that matches a
  keyword but cannot establish a technique carries no mapping at all.
* **Confidence describes how specific the pattern is**, not how likely an
  incident is:

  - ``high``   - a distinct tool name, artifact, or explicit log message that is
    rarely produced by accident.
  - ``medium`` - a specific command shape or parameter combination that also has
    legitimate administrative uses.
  - ``low``    - a word or substring that needs corroborating context.

None of these rules prove malicious activity. They identify records that warrant
review, and every match is reported with its evidence line so a human can judge
it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# ATT&CK technique identifiers used by the catalog, with their public names so
# that reports can explain a mapping instead of showing a bare identifier.
MITRE_TECHNIQUES: dict[str, str] = {
    "T1003": "OS Credential Dumping",
    "T1003.001": "OS Credential Dumping: LSASS Memory",
    "T1003.008": "OS Credential Dumping: /etc/passwd and /etc/shadow",
    "T1053.005": "Scheduled Task/Job: Scheduled Task",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "Command and Scripting Interpreter: PowerShell",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1070": "Indicator Removal",
    "T1070.001": "Indicator Removal: Clear Windows Event Logs",
    "T1070.002": "Indicator Removal: Clear Linux or Mac System Logs",
    "T1070.003": "Indicator Removal: Clear Command History",
    "T1070.004": "Indicator Removal: File Deletion",
    "T1070.006": "Indicator Removal: Timestomp",
    "T1071": "Application Layer Protocol",
    "T1078": "Valid Accounts",
    "T1083": "File and Directory Discovery",
    "T1110": "Brute Force",
    "T1136": "Create Account",
    "T1190": "Exploit Public-Facing Application",
    "T1218": "System Binary Proxy Execution",
    "T1485": "Data Destruction",
    "T1490": "Inhibit System Recovery",
    "T1505.003": "Server Software Component: Web Shell",
    "T1543.003": "Create or Modify System Process: Windows Service",
    "T1548.003": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1552.005": "Unsecured Credentials: Cloud Instance Metadata API",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1562.002": "Impair Defenses: Disable Windows Event Logging",
    "T1562.004": "Impair Defenses: Disable or Modify System Firewall",
    "T1595": "Active Scanning",
}

CATEGORY_LABELS: dict[str, str] = {
    "web-attack": "Web application attack",
    "credential-access": "Credential access",
    "defense-evasion": "Defense evasion / anti-forensics",
    "reconnaissance": "Reconnaissance and discovery",
    "execution": "Execution",
    "persistence": "Persistence",
    "impact": "Impact",
    "command-and-control": "Command and control",
    "authentication": "Authentication",
    "access-control": "Access control",
    "evidence-quality": "Evidence quality",
}

# Order in which categories are presented in the report; also the order used to
# break ties when summarizing.
CATEGORY_ORDER: tuple[str, ...] = (
    "credential-access",
    "defense-evasion",
    "impact",
    "command-and-control",
    "persistence",
    "execution",
    "web-attack",
    "reconnaissance",
    "authentication",
    "access-control",
    "evidence-quality",
)

CONFIDENCE_LABELS: dict[str, str] = {
    "high": "High specificity",
    "medium": "Medium specificity",
    "low": "Low specificity",
}


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    category: str
    pattern: re.Pattern[str]
    rationale: str
    recommendation: str
    confidence: str = "medium"
    # (technique id, why this evidence supports that technique)
    mitre: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def mitre_summary(self) -> list[dict[str, str]]:
        return [
            {
                "technique": technique,
                "name": MITRE_TECHNIQUES.get(technique, "Unmapped technique"),
                "justification": justification,
            }
            for technique, justification in self.mitre
        ]


RULES: tuple[Rule, ...] = (
    # ---------------------------------------------------------------- web ----
    Rule(
        rule_id="sql-injection",
        title="SQL injection payload",
        severity="HIGH",
        category="web-attack",
        confidence="high",
        pattern=_rx(
            r"(?:\bunion\s+(?:all\s+)?select\b|"
            r"\bor\s+\d+\s*=\s*\d+\b|"
            r"(?:'|%27)\s*(?:or|and)\s+(?:'|%27)?\d+\s*=\s*\d+|"
            r"\bsleep\s*\(\s*\d+|"
            r"\bbenchmark\s*\(\s*\d+|"
            r"\bwaitfor\s+delay\b|"
            r"\bxp_cmdshell\b|"
            r"\binformation_schema\b)"
        ),
        rationale=(
            "The record contains a clause shape used by SQL injection: a UNION SELECT, a "
            "tautology such as 'OR 1=1', a time-delay function, or a database-specific "
            "escalation keyword. Database logs and application logs legitimately contain SQL, "
            "which is why the pattern targets injection shapes rather than SQL keywords. "
            "Deliberately obfuscated payloads may not match."
        ),
        recommendation=(
            "Review the request and affected endpoint; validate and encode untrusted input, "
            "and confirm whether the request was blocked or reached the application."
        ),
        mitre=(
            ("T1190", "An injection payload delivered in an HTTP request targets a "
                      "public-facing application."),
        ),
    ),
    Rule(
        rule_id="cross-site-scripting",
        title="Cross-site scripting payload",
        severity="HIGH",
        category="web-attack",
        confidence="high",
        pattern=_rx(
            r"(?:<script\b|%3cscript|javascript\s*:|"
            r"\bon(?:error|load|mouseover)\s*=)"
        ),
        rationale=(
            "The record contains a script tag, a javascript: URL, or an inline event handler. "
            "The same strings appear in security scanners and in blocked-request logs, so "
            "check whether the request was rejected or reached the application."
        ),
        recommendation=(
            "Review the request and affected endpoint, and confirm output encoding is applied "
            "to untrusted values."
        ),
        mitre=(
            ("T1190", "A script payload delivered in a request targets a public-facing "
                      "application."),
        ),
    ),
    Rule(
        rule_id="path-traversal",
        title="Path traversal or sensitive-file probe",
        severity="HIGH",
        category="web-attack",
        confidence="high",
        pattern=_rx(r"(?:\.\./|\.\.\\|%2e%2e(?:%2f|%5c)|/etc/passwd|/windows/win\.ini)"),
        rationale=(
            "The record references parent-directory sequences or well-known system files, "
            "the shape of an attempt to read files outside the intended web root."
        ),
        recommendation=(
            "Inspect the request path and confirm filesystem access is constrained to the "
            "intended directory."
        ),
        mitre=(
            ("T1190", "Traversal sequences are delivered through a public-facing request."),
        ),
    ),
    Rule(
        rule_id="sensitive-resource-probe",
        title="Probe for exposed secrets or administration endpoints",
        severity="HIGH",
        category="reconnaissance",
        confidence="high",
        pattern=_rx(
            r"(?:/\.env(?:\b|/)|/\.git/(?:config|head)|/id_rsa\b|"
            r"/wp-config\.php\b|/actuator/env\b|/phpmyadmin\b)"
        ),
        rationale=(
            "The record requests a path that commonly holds credentials or configuration "
            "(an environment file, a Git directory, a private key, a management console). "
            "Requesting one is reconnaissance; whether anything was returned depends on "
            "the response, which this rule does not evaluate."
        ),
        recommendation=(
            "Check whether the requested resource was served, and rotate any credential "
            "that was exposed."
        ),
        mitre=(
            ("T1552.001", "The requested paths are locations where credentials are "
                          "commonly stored in files."),
            ("T1595", "Sequential requests for known sensitive paths indicate active "
                      "scanning rather than normal browsing."),
        ),
    ),
    Rule(
        rule_id="suspicious-http-method",
        title="Unusual HTTP method observed",
        severity="MEDIUM",
        category="reconnaissance",
        confidence="medium",
        pattern=_rx(r'"(?:TRACE|CONNECT)\s+\S+\s+HTTP/'),
        rationale=(
            "TRACE and CONNECT are rarely used by normal clients and are sometimes probed "
            "during reconnaissance. Legitimate proxies do use CONNECT."
        ),
        recommendation=(
            "Confirm the method is required; disable TRACE and restrict CONNECT where not needed."
        ),
    ),
    Rule(
        rule_id="server-template-injection",
        title="Possible server-side template injection payload",
        severity="HIGH",
        category="web-attack",
        confidence="medium",
        pattern=_rx(
            r"(?:\{\{.{0,80}(?:7\*7|config|self)|\$\{.{0,80}(?:7\*7|jndi:)|"
            r"<%=\s*.*(?:runtime|processbuilder))"
        ),
        rationale=(
            "The record contains template or expression syntax combined with a marker used "
            "to test whether the server evaluates it. The combination is more telling than "
            "either part alone."
        ),
        recommendation=(
            "Review the affected template endpoint and confirm untrusted values are never "
            "evaluated as templates."
        ),
        mitre=(
            ("T1190", "Template injection is attempted through a public-facing request."),
        ),
    ),
    Rule(
        rule_id="command-injection",
        title="Possible command-injection payload",
        severity="HIGH",
        category="execution",
        confidence="medium",
        pattern=_rx(
            r"(?:;\s*(?:cat|curl|wget|bash|sh|powershell)\b|\|\s*(?:bash|sh)\b|"
            r"\$\((?:id|whoami|curl|wget)\b|`(?:id|whoami|curl|wget)\b)"
        ),
        rationale=(
            "The record contains shell metacharacters chained to a command name, the shape "
            "of an attempt to append a command to a larger string. Command substitution and "
            "pipes also occur in legitimate administration scripts."
        ),
        recommendation=(
            "Inspect the process and request context, and isolate the affected host if "
            "execution occurred."
        ),
        mitre=(
            ("T1059", "The payload chains a shell command to an untrusted value, which is "
                      "how command-injection reaches an interpreter."),
        ),
    ),
    Rule(
        rule_id="server-side-request-forgery",
        title="Cloud instance metadata endpoint addressed",
        severity="HIGH",
        category="credential-access",
        confidence="high",
        pattern=_rx(
            r"(?:169\.254\.169\.254|metadata\.google\.internal|"
            r"metadata\.azure\.internal)"
        ),
        rationale=(
            "The record addresses a link-local or provider-specific metadata host. Reaching it "
            "can yield temporary cloud credentials, and ordinary application traffic has little "
            "reason to address it. This rule requires the metadata *address*: a bare metadata "
            "*path* is reported separately, because the metadata service's own access log "
            "contains those paths legitimately."
        ),
        recommendation=(
            "Check whether the request reached a workload metadata service, and rotate any "
            "credentials that may have been exposed."
        ),
        mitre=(
            ("T1552.005", "The cloud instance metadata API is the credential source this "
                          "rule detects being addressed."),
        ),
    ),
    Rule(
        rule_id="cloud-metadata-path-reference",
        title="Cloud metadata API path referenced",
        severity="MEDIUM",
        category="reconnaissance",
        confidence="low",
        pattern=_rx(r"/latest/meta-data/|/metadata/instance|/computeMetadata/v1/"),
        rationale=(
            "The record contains a cloud metadata API path without the metadata address. "
            "When this appears in the metadata service's own access log it is normal traffic, "
            "and when it appears in an application log it may be a request being proxied or "
            "probed. The path alone cannot distinguish the two, which is why it is reported "
            "at lower severity than the address-based rule."
        ),
        recommendation=(
            "Establish which component produced the record. If it is not the metadata service "
            "itself, check whether an application or proxy forwarded the request."
        ),
    ),
    Rule(
        rule_id="suspicious-script-execution",
        title="Suspicious script or LOLBin execution pattern",
        severity="HIGH",
        category="execution",
        confidence="high",
        pattern=_rx(
            r"(?:powershell(?:\.exe)?[^\r\n]{0,100}(?:-enc(?:odedcommand)?\b|frombase64string)|"
            r"certutil(?:\.exe)?[^\r\n]{0,100}-decode|mshta(?:\.exe)?\s+https?://)"
        ),
        rationale=(
            "The record shows a signed system binary being used to decode or fetch content "
            "(encoded PowerShell, certutil -decode, mshta with a URL). These are standard "
            "administration tools, so the pattern indicates the technique rather than intent."
        ),
        recommendation=(
            "Review process creation and parent-child process records for this host and user."
        ),
        mitre=(
            ("T1059.001", "Encoded PowerShell is a PowerShell interpreter invocation."),
            ("T1218", "certutil and mshta are signed system binaries used to proxy execution."),
        ),
    ),
    Rule(
        rule_id="webshell-indicator",
        title="Web shell indicator",
        severity="HIGH",
        category="persistence",
        confidence="high",
        pattern=_rx(r"\b(?:webshell|web shell|c99shell|r57shell|b374k)\b|/shell\.(?:php|jsp|asp)\b"),
        rationale=(
            "The record names a web shell or a common web shell filename/payload. This is a "
            "strong indicator, but the string can also come from an antivirus alert, a "
            "blocked-request log, or a scanner report rather than an active shell."
        ),
        recommendation=(
            "Preserve the relevant logs, inspect the web root for the named file, and review "
            "requests that created or invoked it."
        ),
        mitre=(
            ("T1505.003", "A web shell is server software placed to maintain access."),
        ),
    ),
    Rule(
        rule_id="malware-or-exploit",
        title="Malware or exploit keyword in record",
        severity="MEDIUM",
        category="impact",
        confidence="low",
        pattern=_rx(r"\b(?:ransomware|cryptominer|crypto-miner|exploit attempt|malware detected)\b"),
        rationale=(
            "The record contains a keyword associated with malware or exploitation. This is "
            "the weakest form of match: the word may come from a detection tool, a blocked "
            "request, a documentation page, or an unrelated filename."
        ),
        recommendation=(
            "Read the surrounding records before acting; treat this as a pointer to evidence "
            "rather than a finding on its own."
        ),
    ),
    # ------------------------------------------------- anti-forensics et al ----
    Rule(
        rule_id="log-clearing",
        title="Event or audit log cleared",
        severity="HIGH",
        category="defense-evasion",
        confidence="high",
        pattern=_rx(
            r"(?:wevtutil(?:\.exe)?\s+cl\b|Clear-EventLog|Remove-EventLog|"
            r"the\s+audit\s+log\s+was\s+cleared|audit\s+log\s+(?:was\s+)?cleared|"
            r"event.?id[:\s]+1102\b|event.?id[:\s]+104\b|"
            r"wevtutil(?:\.exe)?\s+clear-log)"
        ),
        rationale=(
            "The record shows an event or audit log being cleared, either by command "
            "(wevtutil cl, Clear-EventLog) or by the Windows event it generates "
            "(Security 1102, System 104). Clearing logs destroys exactly the evidence an "
            "investigation needs, and is a well-known anti-forensic action."
        ),
        recommendation=(
            "Treat prior logs from this host as incomplete. Capture volatile evidence now, "
            "identify which account and process cleared the log, and check for a central "
            "log collector that still holds earlier records."
        ),
        mitre=(
            ("T1070.001", "The matched evidence is the clearing of Windows event logs."),
            ("T1070.002", "Equivalent commands on Linux or macOS clear system logs."),
        ),
    ),
    Rule(
        rule_id="audit-policy-tampering",
        title="Audit policy changed or disabled",
        severity="HIGH",
        category="defense-evasion",
        confidence="high",
        pattern=_rx(
            r"(?:auditpol[^\r\n]{0,60}/clear\b|"
            r"auditpol[^\r\n]{0,80}/set[^\r\n]{0,60}(?:disable|none)|"
            r"\bevent.?id[:\s]+4719\b|"
            r"audit\s+polic(?:y|ies)\s+(?:was\s+)?changed)"
        ),
        rationale=(
            "The record shows the system audit policy being changed or cleared. Unlike "
            "deleting existing logs, this stops future records from being created, so the "
            "gap may only become visible later."
        ),
        recommendation=(
            "Confirm who changed the audit policy and why, and verify that required audit "
            "categories are still enabled."
        ),
        mitre=(
            ("T1562.002", "Disabling Windows event logging is the specific impairment this "
                          "rule detects."),
        ),
    ),
    Rule(
        rule_id="security-tool-disabled",
        title="Security control disabled or stopped",
        severity="HIGH",
        category="defense-evasion",
        confidence="medium",
        pattern=_rx(
            r"(?:Set-MpPreference[^\r\n]{0,80}Disable[A-Za-z]+|"
            r"(?:sc|net)(?:\.exe)?\s+stop\s+[\"']?(?:WinDefend|Sense|WdNisSvc|MsMpSvc|"
            r"Windows\s+Defender)|"
            r"systemctl\s+(?:stop|disable)\s+(?:auditd|firewalld|apparmor|selinux)|"
            r"service\s+(?:auditd|iptables|ufw)\s+stop|setenforce\s+0|ufw\s+disable|"
            r"netsh\s+advfirewall\s+set\s+\S+\s+state\s+off|iptables\s+-F\b)"
        ),
        rationale=(
            "The record shows a host security control being stopped or turned off - "
            "real-time malware protection, the audit daemon, SELinux enforcement, or the "
            "host firewall. Each of these is also done during legitimate maintenance, so "
            "the change needs to be matched to a change record."
        ),
        recommendation=(
            "Verify the action was authorised. If not, re-enable the control, preserve its "
            "state for review, and look for activity in the window where it was off."
        ),
        mitre=(
            ("T1562.001", "Disabling or modifying security tools is the impairment observed."),
            ("T1562.004", "Disabling or flushing the host firewall is also covered."),
        ),
    ),
    Rule(
        rule_id="evidence-deletion",
        title="Command history or log file deleted or truncated",
        severity="HIGH",
        category="defense-evasion",
        confidence="medium",
        pattern=_rx(
            r"(?:history\s+-c\b|"
            r"rm\s+[^\r\n]{0,40}(?:\.bash_history|\.zsh_history|\.sh_history)|"
            r"truncate\s+-s\s*0\s+/var/log|"
            r"(?:^|[\s;&|])>\s*/var/log/\S+|"
            r"del\s+[^\r\n]{0,60}(?:PSReadLine|ConsoleHost_history)|"
            r"Remove-Item[^\r\n]{0,60}(?:ConsoleHost_history|\.bash_history)|"
            r"shred\s+-[a-z]*\s|sdelete(?:\.exe)?\s|cipher\s+/w\b)"
        ),
        rationale=(
            "The record shows shell history being cleared, or log files being deleted, "
            "truncated, or securely wiped. `history -c` and a log redirect are also used by "
            "careless but legitimate scripts, so correlate with who ran it and when."
        ),
        recommendation=(
            "Check whether the deleted history or log is recoverable from a forwarder or "
            "backup, and review what the same session did beforehand."
        ),
        mitre=(
            ("T1070.003", "Clearing command history is the specific indicator matched."),
            ("T1070.004", "Deleting log files removes records of activity."),
            ("T1485", "Secure-wipe tools such as shred or sdelete destroy data outright."),
        ),
    ),
    Rule(
        rule_id="shadow-copy-deletion",
        title="Backup or shadow copy deletion",
        severity="HIGH",
        category="impact",
        confidence="high",
        pattern=_rx(
            r"(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|"
            r"wbadmin\s+delete\s+(?:catalog|systemstatebackup)|"
            r"Get-WmiObject[^\r\n]{0,40}Win32_ShadowCopy[^\r\n]{0,40}Delete)"
        ),
        rationale=(
            "The record shows volume shadow copies or the backup catalog being deleted. "
            "This destroys the ability to restore files and is a recognised precursor to "
            "ransomware encryption."
        ),
        recommendation=(
            "Treat any encryption or destructive activity on this host as urgent. Verify "
            "offline backups exist, and identify the account and parent process that ran "
            "the command."
        ),
        mitre=(
            ("T1490", "Deleting shadow copies or the backup catalog inhibits system recovery."),
        ),
    ),
    Rule(
        rule_id="timestomping",
        title="File timestamp modification tooling",
        severity="MEDIUM",
        category="defense-evasion",
        confidence="medium",
        pattern=_rx(
            r"(?:timestomp\b|Set-MacAttribute\b|"
            r"Set-ItemProperty[^\r\n]{0,80}LastWriteTime|"
            r"\.CreationTime\s*=\s*\[?datetime)"
        ),
        rationale=(
            "The record references tooling that alters file timestamps. Modified timestamps "
            "undermine timeline analysis, which is why the technique is used to hide activity."
        ),
        recommendation=(
            "Compare file timestamps against filesystem metadata and any external copy, and "
            "treat a file timeline that contradicts other sources as unreliable."
        ),
        mitre=(
            ("T1070.006", "Modifying file timestamps is the indicator matched."),
        ),
    ),
    Rule(
        rule_id="credential-dumping",
        title="Credential dumping indicator",
        severity="HIGH",
        category="credential-access",
        confidence="high",
        pattern=_rx(
            r"(?:mimikatz|sekurlsa|lsass\.dmp|procdump[^\r\n]{0,60}lsass|"
            r"comsvcs\.dll[^\r\n]{0,40}(?:MiniDump|#24)|"
            r"reg\s+save[^\r\n]{0,40}HKLM\\SAM|ntds\.dit|"
            r"(?:cat|less|more|cp|copy|strings|grep|awk|head|tail)\s+[^\r\n]{0,30}/etc/shadow)"
        ),
        rationale=(
            "The record names tooling or artifacts associated with extracting credential "
            "material - a memory dump of LSASS, a copy of the SAM hive, the Active Directory "
            "database, or a read of /etc/shadow."
        ),
        recommendation=(
            "Identify the account and host, preserve the evidence, and treat all credentials "
            "that were present on that system as exposed."
        ),
        mitre=(
            ("T1003.001", "Dumping LSASS memory is the credential source referenced."),
            ("T1003.008", "Reading /etc/shadow targets the Unix password database."),
            ("T1003", "Copying the SAM hive or ntds.dit targets stored credential material."),
        ),
    ),
    Rule(
        rule_id="reverse-shell-or-c2",
        title="Possible reverse shell or command-and-control channel",
        severity="HIGH",
        category="command-and-control",
        confidence="medium",
        pattern=_rx(
            r"(?:nc\s+(?:-[a-z]*e|--exec)|ncat\s+(?:-[a-z]*e|--exec)|"
            r"/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+|bash\s+-i\s*>&|"
            r"socat\s+[^\r\n]{0,40}exec:|"
            r"IEX\s*\(|DownloadString\(|"
            r"Invoke-WebRequest[^\r\n]{0,80}-OutFile[^\r\n]{0,40}\.(?:exe|dll|ps1))"
        ),
        rationale=(
            "The record shows a shape used to connect a shell back to a remote host or to "
            "fetch and run a payload: netcat with command execution, a /dev/tcp redirect, a "
            "PowerShell download cradle, or socat exec. Administrators do use several of "
            "these deliberately, so confirm the destination and the account."
        ),
        recommendation=(
            "Identify the destination address and process owner, and block or investigate "
            "the remote endpoint."
        ),
        mitre=(
            ("T1059.004", "A Unix shell bound to a socket is a shell interpreter invocation."),
            ("T1071", "The channel carries command traffic over an application-layer protocol."),
        ),
    ),
    Rule(
        rule_id="persistence-mechanism",
        title="Autostart or service persistence created",
        severity="MEDIUM",
        category="persistence",
        confidence="low",
        pattern=_rx(
            r"(?:schtasks(?:\.exe)?\s+/create\b|Register-ScheduledTask\b|New-ScheduledTask\b|"
            r"reg(?:\.exe)?\s+add[^\r\n]{0,80}\\(?:Run|RunOnce)\b|"
            r"New-Service\b|sc(?:\.exe)?\s+create\b)"
        ),
        rationale=(
            "The record shows a scheduled task, run-key entry, or service being created. "
            "Software installers and administrators do this routinely, so the signal is the "
            "mechanism rather than intent; what matters is the binary being registered."
        ),
        recommendation=(
            "Check what executable the entry points at, and whether it matches an approved "
            "installation or change."
        ),
        mitre=(
            ("T1053.005", "Creating a scheduled task is the persistence mechanism matched."),
            ("T1543.003", "Creating or modifying a service is also matched."),
        ),
    ),
    Rule(
        rule_id="privilege-or-account-change",
        title="Privileged account or command activity",
        severity="MEDIUM",
        category="persistence",
        confidence="medium",
        pattern=_rx(
            r"\b(?:useradd|adduser|new user|account created|added to (?:the )?(?:sudo|admin) group|"
            r"privilege escalation|sudo:.*COMMAND=)\b"
        ),
        rationale=(
            "The record shows an account being created or added to a privileged group, or a "
            "privileged command being run through sudo. These are normal administrative "
            "actions that are also used to establish durable access."
        ),
        recommendation=(
            "Confirm the account change or privileged command was authorised, and that the "
            "account still needs the access it was given."
        ),
        mitre=(
            ("T1136", "Creating a local or domain account is the action matched."),
            ("T1548.003", "A recorded sudo command is privileged execution via sudo."),
        ),
    ),
    # ------------------------------------------------------------ generic ----
    Rule(
        rule_id="authentication-failure",
        title="Authentication failure",
        severity="MEDIUM",
        category="authentication",
        confidence="high",
        pattern=_rx(
            r"\b(?:failed password|authentication failure|authentication failed|"
            r"login failed|failed login|invalid user|user unknown)\b"
        ),
        rationale=(
            "The record reports a rejected authentication attempt. A single failure is "
            "routine; the value is in the pattern across records, which is reported "
            "separately as a correlated finding."
        ),
        recommendation=(
            "Check whether failures repeat for the same account or source address."
        ),
    ),
    Rule(
        rule_id="access-control",
        title="Access-control denial",
        severity="LOW",
        category="access-control",
        confidence="low",
        pattern=_rx(
            r"\b(?:unauthorized|permission denied|access denied|forbidden request|"
            r"account locked|account disabled)\b"
        ),
        rationale=(
            "The record reports an access decision that denied an action. Denials are "
            "expected in normal operation, so this rule is deliberately low severity."
        ),
        recommendation="Verify whether the denied action was expected.",
    ),
)

# Rules whose category marks them as anti-forensic or defense-evasion activity.
RULE_BY_ID: dict[str, Rule] = {rule.rule_id: rule for rule in RULES}
