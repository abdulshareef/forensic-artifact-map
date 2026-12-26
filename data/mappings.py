"""Hand-written mappings. Keys of COMPONENT are ATT&CK data component names; values are recipe IDs."""
def m(spec):
    out = {}
    for line in spec.strip().splitlines():
        key, ids = line.split('|')
        out[key.strip()] = ids.split()
    return out

COMPONENT = {}
def _group(names, ids):
    for n in names.split(','):
        COMPONENT[n.strip()] = ids.split()

_group('Process Creation,Process Metadata,Process Termination', 'PROC')
_group('Process Access,Process Modification,OS API Execution', 'PROC MEM')
_group('Command Execution,Script Execution', 'SCRIPT PROC')
_group('File Access,File Creation,File Deletion,File Metadata,File Modification', 'FILE')
_group('Malware Content,Malware Metadata', 'HASH')
_group('Windows Registry Key Access,Windows Registry Key Creation,Windows Registry Key Deletion,Windows Registry Key Modification', 'REG')
_group('Network Connection Creation,Network Traffic Flow', 'NET-LOG NET-LIVE')
_group('Network Traffic Content', 'PCAP NET-LOG')
_group('Application Log Content', 'APPLOG SYSLOG')
_group('Logon Session Creation,Logon Session Metadata,User Account Authentication', 'AUTH')
_group('User Account Creation,User Account Deletion,User Account Metadata,User Account Modification,Group Enumeration,Group Metadata,Group Modification', 'ACCOUNT')
_group('Active Directory Credential Request,Active Directory Object Access,Active Directory Object Creation,Active Directory Object Deletion,Active Directory Object Modification', 'AD')
_group('Service Creation,Service Metadata,Service Modification', 'SERVICE')
_group('Scheduled Job Creation,Scheduled Job Metadata,Scheduled Job Modification', 'SCHED')
_group('WMI Creation', 'WMI')
_group('Driver Load,Driver Metadata,Module Load,Kernel Module Load', 'DRIVER')
_group('Firmware Modification,Drive Modification,Drive Access,Drive Creation', 'FIRMWARE REMOVABLE')
_group('Named Pipe Metadata,Network Share Access', 'SHARE')
_group('Host Status,Firewall Disable,Firewall Enumeration,Firewall Metadata,Firewall Rule Modification', 'SYSLOG NETDEV')
_group('Response Content,Response Metadata,Active DNS,Passive DNS,Domain Registration,Certificate Registration,Social Media', 'EXTERNAL')
_group('Cloud Service Disable,Cloud Service Enumeration,Cloud Service Metadata,Cloud Service Modification,Cloud Storage Access,Cloud Storage Creation,Cloud Storage Deletion,Cloud Storage Enumeration,Cloud Storage Metadata,Cloud Storage Modification,Web Credential Creation,Web Credential Usage', 'CLOUD-AWS CLOUD-AZURE CLOUD-GCP SAAS')
_group('Instance Creation,Instance Deletion,Instance Enumeration,Instance Metadata,Instance Modification,Instance Start,Instance Stop,Snapshot Creation,Snapshot Deletion,Snapshot Enumeration,Snapshot Metadata,Snapshot Modification,Volume Creation,Volume Deletion,Volume Enumeration,Volume Metadata,Volume Modification,Image Creation,Image Deletion,Image Metadata,Image Modification', 'VIRT CLOUD-AWS CLOUD-AZURE CLOUD-GCP')
_group('Container Creation,Container Enumeration,Container Start,Pod Creation,Pod Enumeration,Pod Modification', 'CONTAINER')

# official log-source name prefix -> recipes (added to the component mapping)
LOGSOURCE = {'AWS:': ['CLOUD-AWS'], 'azure:': ['CLOUD-AZURE'], 'gcp:': ['CLOUD-GCP'], 'm365:': ['M365'], 'saas:': ['SAAS'],
    'esxi:': ['VIRT'], 'esxcli:': ['VIRT'], 'networkdevice:': ['NETDEV'], 'kubernetes:': ['CONTAINER'], 'docker:': ['CONTAINER'],
    'containerd:': ['CONTAINER'], 'Application:Mail': ['MAIL'], 'WinEventLog:PowerShell': ['SCRIPT'], 'WinEventLog:WMI': ['WMI']}
# recipes that only make sense when the technique lists a matching platform
PLATFORM_ONLY = {'REG': {'Windows'}, 'AD': {'Windows'}, 'WMI': {'Windows'},
    'CLOUD-AWS': {'IaaS'}, 'CLOUD-AZURE': {'IaaS', 'Identity Provider'}, 'CLOUD-GCP': {'IaaS'}}

# Examiner additions where the official log sources miss evidence a case normally needs (parents apply to sub-techniques)
EXTRA = m('''
T1190|APPLOG FILE MEM
T1505.003|APPLOG FILE HASH MEM
T1133|AUTH NETDEV
T1195|DEPS HASH
T1486|MEM
T1110|APPLOG
T1566|MAIL BROWSER
T1539|BROWSER
''')

# ATLAS: parent technique -> recipes. Sub-techniques inherit unless listed.
ATLAS = m('''
AML.T0000|EXTERNAL
AML.T0001|EXTERNAL
AML.T0002|EXTERNAL
AML.T0003|APPLOG EXTERNAL
AML.T0004|EXTERNAL
AML.T0005|AI-API EXTERNAL
AML.T0006|NET-LOG APPLOG AI-API
AML.T0007|FILE AUTH AI-MODEL
AML.T0008|EXTERNAL
AML.T0010|DEPS HASH
AML.T0010.000|FIRMWARE EXTERNAL
AML.T0010.002|AI-DATA DEPS
AML.T0010.003|AI-MODEL DEPS
AML.T0010.004|CONTAINER DEPS
AML.T0010.005|AI-AGENT DEPS
AML.T0011|PROC FILE
AML.T0011.000|PROC FILE AI-MODEL
AML.T0011.001|PROC DEPS
AML.T0011.002|AI-AGENT AI-TOOLCALL
AML.T0011.003|BROWSER MAIL NET-LOG
AML.T0012|AUTH AI-API
AML.T0013|AI-API AI-PROMPT
AML.T0014|AI-API AI-PROMPT
AML.T0015|AI-PROMPT AI-API AI-MODEL
AML.T0016|EXTERNAL
AML.T0017|EXTERNAL
AML.T0018|AI-MODEL HASH
AML.T0020|AI-DATA
AML.T0021|EXTERNAL AI-API
AML.T0024|AI-API AI-PROMPT NET-LOG
AML.T0025|NET-LOG PCAP PROC
AML.T0029|AI-API APPLOG NET-LOG
AML.T0031|AI-MODEL AI-DATA AI-API
AML.T0034|AI-API
AML.T0034.002|AI-API AI-TOOLCALL
AML.T0035|FILE AI-MODEL AUTH
AML.T0036|APPLOG SAAS AUTH
AML.T0037|FILE PROC
AML.T0040|AI-API AUTH
AML.T0041|EXTERNAL REMOVABLE
AML.T0042|AI-API AI-PROMPT
AML.T0043|AI-PROMPT AI-API
AML.T0044|FILE AUTH AI-MODEL
AML.T0046|AI-API APPLOG
AML.T0047|AI-API AI-PROMPT
AML.T0048|AI-PROMPT AI-TOOLCALL APPLOG
AML.T0049|APPLOG PROC NET-LOG MEM
AML.T0050|PROC SCRIPT
AML.T0051|AI-PROMPT AI-TOOLCALL
AML.T0051.001|AI-PROMPT AI-RAG AI-TOOLCALL
AML.T0052|MAIL BROWSER AI-PROMPT
AML.T0053|AI-TOOLCALL AI-AGENT
AML.T0054|AI-PROMPT
AML.T0054.001|AI-MODEL AI-PROMPT
AML.T0055|FILE AUTH SCRIPT
AML.T0059|AI-DATA
AML.T0060|EXTERNAL DEPS
AML.T0061|AI-PROMPT AI-MEMORY
AML.T0062|AI-PROMPT AI-API
AML.T0063|AI-PROMPT AI-API
AML.T0064|AI-PROMPT EXTERNAL
AML.T0065|AI-PROMPT
AML.T0066|AI-RAG EXTERNAL
AML.T0067|AI-PROMPT AI-RAG
AML.T0068|AI-PROMPT
AML.T0069|AI-PROMPT AI-HIDDEN
AML.T0070|AI-RAG
AML.T0071|AI-RAG AI-PROMPT
AML.T0072|NET-LOG NET-LIVE PCAP
AML.T0073|MAIL AUTH EXTERNAL
AML.T0074|FILE HASH
AML.T0075|AUTH SAAS
AML.T0076|AI-MODEL HASH
AML.T0077|AI-PROMPT BROWSER NET-LOG
AML.T0078|BROWSER NET-LOG
AML.T0079|EXTERNAL
AML.T0080|AI-MEMORY AI-PROMPT
AML.T0081|AI-AGENT FILE
AML.T0082|AI-RAG AI-PROMPT
AML.T0083|AI-AGENT AUTH
AML.T0084|AI-AGENT AI-PROMPT
AML.T0085|AI-TOOLCALL AI-RAG
AML.T0085.002|AI-MEMORY AI-PROMPT
AML.T0085.003|AI-HIDDEN AI-PROMPT
AML.T0086|AI-TOOLCALL NET-LOG
AML.T0087|EXTERNAL
AML.T0088|MAIL EXTERNAL HASH
AML.T0089|AUTH SAAS NET-LOG
AML.T0090|PROC MEM
AML.T0091|AUTH SAAS
AML.T0092|AI-MEMORY AI-PROMPT BROWSER
AML.T0093|AI-PROMPT APPLOG MAIL
AML.T0094|AI-PROMPT AI-MEMORY
AML.T0095|EXTERNAL
AML.T0096|AI-API NET-LOG
AML.T0097|PROC
AML.T0098|AI-TOOLCALL AI-AGENT AUTH
AML.T0099|AI-TOOLCALL AI-RAG
AML.T0100|AI-TOOLCALL BROWSER
AML.T0101|AI-TOOLCALL FILE CLOUD-AWS
AML.T0102|AI-PROMPT PROC SCRIPT
AML.T0103|AI-AGENT PROC CONTAINER
AML.T0105|CONTAINER VIRT PROC
AML.T0106|PROC MEM AUTH
AML.T0107|PROC MEM SYSLOG
AML.T0108|AI-AGENT PROC NET-LOG
AML.T0109|AI-AGENT DEPS
AML.T0110|AI-AGENT AI-TOOLCALL
AML.T0111|EXTERNAL DEPS
AML.T0112|MEM PROC FILE
AML.T0112.000|AI-AGENT PROC MEM
AML.T0113|BROWSER AUTH PROC
AML.T0114|AI-PROMPT AUTH
AML.T0115|EXTERNAL DEPS
AML.T0116|NET-LOG APPLOG
AML.T0117|APPLOG NET-LOG AUTH
AML.T0118|AI-TOOLCALL AI-MEMORY
AML.T0119|APPLOG DEPS PROC
AML.T0120|EXTERNAL
AML.T0121|AI-AGENT FILE
AML.T0122|NET-LOG AUTH PROC
AML.T0123|FILE HASH
AML.T0124|AI-TOOLCALL NET-LOG AUTH
AML.T0125|ACCOUNT SAAS
AML.T0126|FILE PROC SAAS
AML.T0127|FILE
AML.T0128|EXTERNAL NET-LOG
AML.T0129|AI-PROMPT HASH
AML.T0130|AI-PROMPT AI-MEMORY AI-RAG
AML.T0131|BROWSER MAIL AI-PROMPT
AML.T0132|NET-LOG AI-API APPLOG
AML.T0133|AI-PROMPT AI-TOOLCALL
AML.T0134|APPLOG AI-RAG EXTERNAL
AML.T0135|AI-PROMPT APPLOG
AML.T0136|AI-PROMPT APPLOG
AML.T0137|AI-API AI-PROMPT AI-DATA
AML.T0138|SYSLOG FILE AI-TOOLCALL
AML.T0139|AUTH SAAS ACCOUNT
AML.T0140|NET-LOG AI-API
AML.T0141|AI-API NET-LOG
AML.T0142|SCHED AI-AGENT
AML.T0143|AI-PROMPT AI-TOOLCALL AI-MEMORY
AML.T0144|AI-API
AML.T0145|AI-DATA AI-AGENT
AML.T0146|AI-MODEL EXTERNAL
AML.T0147|AI-MODEL AI-DATA
AML.T0148|AI-MODEL HASH DEPS
AML.T0149|MEM AI-MODEL PROC
AML.T0150|APPLOG NET-LOG
AML.T0151|FIRMWARE SYSLOG
AML.T0152|FIRMWARE SYSLOG
AML.T0153|MEM SYSLOG
AML.T0154|AI-AGENT SYSLOG APPLOG
AML.T0155|PROC SYSLOG
AML.T0156|PROC AI-TOOLCALL
AML.T0157|AI-TOOLCALL AI-AGENT SCHED
''')

# OWASP: id | name | recipes | what proves it
def o(spec):
    return [dict(zip(('id', 'name', 'recipes', 'look_for'), [c.strip() for c in l.split('|')])) for l in spec.strip().splitlines()]

OWASP = {
'OWASP Top 10:2025 (web)': o('''
A01:2025|Broken Access Control|APPLOG NET-LOG AUTH|Object or function access by the wrong identity; server requests to internal addresses (SSRF)
A02:2025|Security Misconfiguration|APPLOG FILE NET-LOG|Exposed consoles, default accounts, verbose errors; deployed config against baseline
A03:2025|Software Supply Chain Failures|DEPS HASH PROC|Deployed versus released hashes; unexpected pipeline runs and packages
A04:2025|Cryptographic Failures|NETDEV PCAP FILE|TLS versions and ciphers in use; where keys and plaintext data sit; key access records
A05:2025|Injection|APPLOG PROC NET-LOG|Injection syntax in requests; database errors; web service spawning shells
A06:2025|Insecure Design|APPLOG AUTH|Business actions out of sequence or beyond limits that the design allowed
A07:2025|Authentication Failures|AUTH ACCOUNT SAAS|Spraying, session reuse, MFA changes, logon from new source
A08:2025|Software or Data Integrity Failures|APPLOG DEPS MEM HASH|Serialized object markers; unsigned updates; altered data or code
A09:2025|Security Logging and Alerting Failures|SYSLOG APPLOG|Gaps in timelines, disabled audit, retention shortfall. Record the gap itself as a finding
A10:2025|Mishandling of Exceptional Conditions|APPLOG SYSLOG|Stack traces, fail-open behaviour, partial transactions around errors
'''),
'OWASP API Security Top 10:2023': o('''
API1:2023|Broken Object Level Authorization|APPLOG AUTH|One identity reading many object IDs it does not own
API2:2023|Broken Authentication|AUTH APPLOG|Token reuse, credential stuffing, weak reset flows
API3:2023|Broken Object Property Level Authorization|APPLOG PCAP|Unexpected fields accepted or returned
API4:2023|Unrestricted Resource Consumption|APPLOG NET-LOG|Request bursts, large pages, cost spikes
API5:2023|Broken Function Level Authorization|APPLOG AUTH|Ordinary users calling admin routes
API6:2023|Unrestricted Access to Sensitive Business Flows|APPLOG NET-LOG|Automated repetition of purchase, transfer or signup flows
API7:2023|Server Side Request Forgery|APPLOG NET-LOG|User-supplied URLs; outbound calls to metadata or internal hosts
API8:2023|Security Misconfiguration|APPLOG FILE NET-LOG|Debug routes, permissive CORS, default settings
API9:2023|Improper Inventory Management|NET-LOG APPLOG|Traffic to undocumented or retired API versions
API10:2023|Unsafe Consumption of APIs|APPLOG NET-LOG|Third-party responses trusted and acted on
'''),
'OWASP Top 10 for LLM Applications 2026': o('''
LLM01:2026|Prompt Injection|AI-PROMPT AI-RAG AI-TOOLCALL|Instruction text in user or retrieved content followed by a changed action
LLM02:2026|Sensitive Information Disclosure|AI-PROMPT AI-RAG AI-API|Personal data or secrets in responses, and who received them
LLM03:2026|Excessive Agency|AI-TOOLCALL AI-AGENT|Tool calls beyond the task, missing approval, over-broad permissions
LLM04:2026|Supply Chain|DEPS AI-MODEL AI-AGENT|Unverified models, adapters, plugins and packages
LLM05:2026|Data and Model Poisoning|AI-DATA AI-MODEL|Dataset or weight changes; trigger-specific behaviour
LLM06:2026|Unbounded Consumption|AI-API|Token, request and cost spikes per key and source
LLM07:2026|Misinformation|AI-PROMPT AI-RAG APPLOG|Exact output, its sources, and the decision taken on it
LLM08:2026|Hidden Context Exposure|AI-HIDDEN AI-PROMPT|System prompt or hidden context appearing in output
LLM09:2026|Vector and Embedding Weaknesses|AI-RAG AUTH|Cross-tenant retrieval, poisoned chunks, open vector database
LLM10:2026|Improper Output Handling|APPLOG PROC BROWSER|Model output executed, rendered or queried without encoding
'''),
'OWASP Top 10 for Agentic Applications 2026': o('''
ASI01|Agent Goal Hijack|AI-PROMPT AI-TOOLCALL AI-RAG|Point where the plan departs from the user's request
ASI02|Tool Misuse and Exploitation|AI-TOOLCALL APPLOG|Legitimate tool used with harmful arguments
ASI03|Identity and Privilege Abuse|AUTH AI-TOOLCALL SAAS|Which credential the agent used and whose authority it carried
ASI04|Agentic Supply Chain Vulnerabilities|AI-AGENT DEPS|Changed tool, MCP server or skill definitions
ASI05|Unexpected Code Execution|PROC SCRIPT CONTAINER|Agent runtime spawning processes; sandbox escape
ASI06|Memory and Context Poisoning|AI-MEMORY AI-RAG|Persisted instructions and when they were written
ASI07|Insecure Inter-Agent Communication|AI-TOOLCALL NET-LOG PCAP|Unauthenticated, spoofed or replayed agent messages
ASI08|Cascading Failures|AI-TOOLCALL APPLOG AI-API|First faulty step and how it propagated, by trace ID
ASI09|Human-Agent Trust Exploitation|AI-PROMPT AI-TOOLCALL MAIL|What the approver was shown versus what ran
ASI10|Rogue Agents|AI-AGENT PROC NET-LOG|Unregistered agents, actions after revocation, self-replication
'''),
}
