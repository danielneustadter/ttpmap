"""Curated behavioral cue phrases for high-frequency ATT&CK techniques.

Why this exists: BM25 over technique descriptions retrieves plausible candidates
but has no idea which phrasings analysts actually use. "Dumped LSASS" and
"appended a .locked extension" are near-conclusive to a human and unremarkable
to a bag-of-words model. This table encodes that judgment explicitly, so it can
be reviewed, argued with, and version-controlled — rather than hidden inside a
model's weights.

Cues describe *observed behavior as reports phrase it*, not technique names.
Coverage is deliberately partial: ~90 techniques that dominate real intrusion
reporting, not all 697. Techniques outside the table are still reachable through
retrieval; they just do not get this precision boost. See README limitations.

Every ID here is validated against the loaded index by tests/test_gazetteer.py,
because ATT&CK renumbers techniques between versions (v19 split Defense Evasion
into Stealth and Defense Impairment, moving T1562 -> T1685/T1686/T1687).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Cue strength. These are match-confidence weights, not probabilities.
CONCLUSIVE = 0.92  # essentially names the technique
STRONG = 0.78  # strongly implies it; little else explains the phrasing
MODERATE = 0.55  # consistent with it, wants corroboration
WEAK = 0.35  # suggestive only; will not clear threshold alone

CUES: dict[str, tuple[tuple[str, float], ...]] = {
    # --- Initial Access -------------------------------------------------
    "T1566.001": (
        ("spearphishing attachment", CONCLUSIVE),
        ("phishing email with an attachment", CONCLUSIVE),
        ("malicious attachment", STRONG),
        ("weaponized document", STRONG),
        ("macro-enabled document", STRONG),
        ("attached invoice", MODERATE),
        ("phishing attachment", STRONG),
    ),
    "T1566.002": (
        ("spearphishing link", CONCLUSIVE),
        ("phishing link", STRONG),
        ("credential harvesting page", STRONG),
        ("shortened url in the email", MODERATE),
        ("clicked the link in the email", STRONG),
    ),
    "T1190": (
        ("exploited a public-facing", CONCLUSIVE),
        ("exploited an internet-facing", CONCLUSIVE),
        ("exploited the vulnerability in the web", STRONG),
        ("unauthenticated remote code execution", STRONG),
        ("exploited cve", MODERATE),
        ("vulnerable appliance", MODERATE),
    ),
    "T1133": (
        ("external remote services", CONCLUSIVE),
        ("vpn appliance", STRONG),
        ("logged in over the vpn", STRONG),
        ("exposed rdp", STRONG),
        ("internet-exposed remote access", STRONG),
        ("citrix gateway", STRONG),
        ("vpn gateway", STRONG),
        ("remote access gateway", STRONG),
        ("authenticated to the gateway", MODERATE),
    ),
    "T1078": (
        ("valid accounts", CONCLUSIVE),
        ("legitimate credentials", STRONG),
        ("compromised credentials", STRONG),
        ("stolen credentials to log in", STRONG),
        ("valid user account", MODERATE),
    ),
    "T1195.002": (
        ("supply chain compromise", CONCLUSIVE),
        ("compromised software update", STRONG),
        ("trojanized installer", STRONG),
        ("backdoored library", STRONG),
    ),
    # --- Execution ------------------------------------------------------
    "T1059.001": (
        ("powershell", STRONG),
        ("encoded powershell command", CONCLUSIVE),
        ("powershell -enc", CONCLUSIVE),
        ("invoke-expression", CONCLUSIVE),
        ("iex", MODERATE),
        ("powershell script", STRONG),
        ("downloadstring", STRONG),
    ),
    "T1059.003": (
        ("cmd.exe", STRONG),
        ("command prompt", MODERATE),
        ("batch script", STRONG),
        ("cmd /c", CONCLUSIVE),
    ),
    "T1059.005": (
        ("visual basic script", CONCLUSIVE),
        ("vbscript", CONCLUSIVE),
        ("wscript", STRONG),
        ("cscript", STRONG),
        (".vbs", STRONG),
    ),
    "T1059.007": (
        ("javascript", MODERATE),
        ("jscript", STRONG),
        ("malicious javascript", STRONG),
        ("obfuscated javascript", STRONG),
    ),
    "T1059.004": (
        ("bash script", STRONG),
        ("shell script", MODERATE),
        ("/bin/sh", STRONG),
        ("curl piped to bash", CONCLUSIVE),
    ),
    "T1047": (
        ("windows management instrumentation", CONCLUSIVE),
        ("wmic", CONCLUSIVE),
        ("wmi", STRONG),
    ),
    "T1204.002": (
        ("user opened the attachment", CONCLUSIVE),
        ("victim executed the file", STRONG),
        ("enabled the macro", STRONG),
        ("double-clicked", MODERATE),
    ),
    "T1569.002": (
        ("psexec", CONCLUSIVE),
        ("created a service to execute the payload", STRONG),
        ("executed the binary as a windows service", STRONG),
    ),
    # --- Persistence ----------------------------------------------------
    "T1547.001": (
        ("run key", CONCLUSIVE),
        ("registry run key", CONCLUSIVE),
        ("currentversion\\run", CONCLUSIVE),
        ("startup folder", STRONG),
        ("autostart entry", STRONG),
    ),
    "T1543.003": (
        ("created a windows service", CONCLUSIVE),
        ("installed a service for persistence", CONCLUSIVE),
        ("new service was registered", STRONG),
        ("service was created to persist", STRONG),
    ),
    "T1053.005": (
        ("scheduled task", CONCLUSIVE),
        ("schtasks", CONCLUSIVE),
        ("task scheduler", STRONG),
        ("created a task to run", STRONG),
    ),
    "T1136.001": (
        ("created a local account", CONCLUSIVE),
        ("added a new local user", CONCLUSIVE),
        ("net user /add", CONCLUSIVE),
    ),
    "T1098": (
        ("account manipulation", CONCLUSIVE),
        ("added the account to the administrators group", STRONG),
        ("modified group membership", STRONG),
        ("reset the password of", MODERATE),
    ),
    "T1505.003": (
        ("web shell", CONCLUSIVE),
        ("webshell", CONCLUSIVE),
        ("aspx file dropped in the web root", STRONG),
        ("china chopper", STRONG),
    ),
    # --- Privilege Escalation -------------------------------------------
    "T1068": (
        ("privilege escalation exploit", CONCLUSIVE),
        ("kernel exploit", STRONG),
        ("exploited a local privilege escalation", CONCLUSIVE),
        ("elevated to system via an exploit", STRONG),
    ),
    "T1548.002": (
        ("uac bypass", CONCLUSIVE),
        ("bypassed user account control", CONCLUSIVE),
        ("fodhelper", STRONG),
        ("auto-elevate", MODERATE),
    ),
    "T1134.001": (
        ("token impersonation", CONCLUSIVE),
        ("stole a token", STRONG),
        ("impersonated the token of", STRONG),
    ),
    # --- Stealth / Defense Impairment -----------------------------------
    "T1027": (
        ("obfuscated", MODERATE),
        ("base64-encoded payload", STRONG),
        ("obfuscated payload", STRONG),
        ("string encryption to hide", STRONG),
    ),
    "T1027.002": (
        ("packed with a custom packer", CONCLUSIVE),
        ("upx-packed", CONCLUSIVE),
        ("software packing", CONCLUSIVE),
        ("packed executable", STRONG),
    ),
    "T1140": (
        ("decoded at runtime", STRONG),
        ("deobfuscated itself", CONCLUSIVE),
        ("decrypts its payload", STRONG),
        ("xor-decoded", STRONG),
    ),
    "T1070": (
        ("removed indicators", STRONG),
        ("anti-forensic", STRONG),
        ("covered their tracks", MODERATE),
    ),
    "T1070.004": (
        ("deleted the payload", STRONG),
        ("deleted its own executable", CONCLUSIVE),
        ("self-deleted", CONCLUSIVE),
        ("removed the dropped file", STRONG),
        ("deleted the dropped file", STRONG),
    ),
    "T1685.005": (
        ("cleared the windows event logs", CONCLUSIVE),
        ("cleared the event logs", STRONG),
        ("wevtutil cl", CONCLUSIVE),
        ("wiped the security event log", STRONG),
    ),
    "T1685.006": (
        ("cleared linux system logs", CONCLUSIVE),
        ("truncated the access log", CONCLUSIVE),
        ("truncated the web server access log", CONCLUSIVE),
        ("cleared /var/log", CONCLUSIVE),
        ("removed entries from syslog", CONCLUSIVE),
    ),
    "T1053.003": (
        ("cron job", CONCLUSIVE),
        ("cron entry", CONCLUSIVE),
        ("crontab", CONCLUSIVE),
        ("added a cron entry to re-establish", CONCLUSIVE),
    ),
    "T1685": (
        ("disabled the antivirus", CONCLUSIVE),
        ("disabled windows defender", CONCLUSIVE),
        ("tampered with the edr", CONCLUSIVE),
        ("killed the security agent", STRONG),
        ("added an exclusion to defender", STRONG),
        ("uninstalled the security tool", STRONG),
    ),
    "T1686": (
        ("disabled the firewall", CONCLUSIVE),
        ("modified firewall rules to allow", STRONG),
        ("netsh advfirewall set", STRONG),
    ),
    "T1036.005": (
        ("masquerading as a legitimate", CONCLUSIVE),
        ("named the binary svchost", STRONG),
        ("mimicked a legitimate filename", STRONG),
        ("placed in the system32 directory to blend in", STRONG),
    ),
    "T1055": (
        ("process injection", CONCLUSIVE),
        ("injected into a legitimate process", CONCLUSIVE),
        ("injected shellcode into", STRONG),
        ("hollowed", STRONG),
    ),
    "T1055.012": (
        ("process hollowing", CONCLUSIVE),
        ("created a suspended process and replaced", STRONG),
    ),
    "T1218.011": (
        ("rundll32", CONCLUSIVE),
        ("rundll32.exe", CONCLUSIVE),
    ),
    "T1620": (
        ("reflectively loaded", CONCLUSIVE),
        ("reflective dll loading", CONCLUSIVE),
        ("loaded the assembly in memory", STRONG),
        ("fileless execution from memory", STRONG),
    ),
    "T1497": (
        ("sandbox detection", CONCLUSIVE),
        ("checked for virtual machine artifacts", CONCLUSIVE),
        ("virtual analysis environment", CONCLUSIVE),
        ("whether the host was virtualized", CONCLUSIVE),
        ("anti-analysis check", STRONG),
        ("exited if a debugger", STRONG),
    ),
    "T1480": (
        ("execution guardrail", CONCLUSIVE),
        ("only executed if the domain matched", STRONG),
        ("environmental keying", CONCLUSIVE),
        ("checked the system locale before running", STRONG),
    ),
    # --- Credential Access ----------------------------------------------
    "T1003.001": (
        ("lsass", STRONG),
        ("dumped lsass", CONCLUSIVE),
        ("lsass memory", CONCLUSIVE),
        ("minidump of lsass", CONCLUSIVE),
        ("sekurlsa", CONCLUSIVE),
        ("comsvcs.dll minidump", CONCLUSIVE),
        ("procdump against lsass", CONCLUSIVE),
    ),
    "T1003.002": (
        ("sam database", CONCLUSIVE),
        ("dumped the sam hive", CONCLUSIVE),
        ("reg save hklm\\sam", CONCLUSIVE),
    ),
    "T1003.003": (
        ("ntds.dit", CONCLUSIVE),
        ("dumped the domain controller database", CONCLUSIVE),
        ("ntdsutil", CONCLUSIVE),
        ("volume shadow copy of the domain controller", STRONG),
    ),
    "T1110": (
        ("brute force", CONCLUSIVE),
        ("brute-forced", CONCLUSIVE),
        ("repeated failed logon attempts", STRONG),
    ),
    "T1110.003": (
        ("password spraying", CONCLUSIVE),
        ("password spray campaign", CONCLUSIVE),
        ("sprayed a single password across", CONCLUSIVE),
    ),
    "T1110.004": (
        ("credential stuffing", CONCLUSIVE),
        ("replayed credentials from a prior breach", STRONG),
    ),
    "T1555.003": (
        ("browser credential", CONCLUSIVE),
        ("stole saved passwords from chrome", CONCLUSIVE),
        ("harvested browser-stored credentials", CONCLUSIVE),
        ("login data database", STRONG),
    ),
    "T1552.001": (
        ("credentials in files", CONCLUSIVE),
        ("hardcoded credentials in a script", STRONG),
        ("searched for files containing passwords", STRONG),
        ("unattend.xml", STRONG),
    ),
    "T1558.003": (
        ("kerberoast", CONCLUSIVE),
        ("kerberoasting", CONCLUSIVE),
        ("requested service tickets for offline cracking", CONCLUSIVE),
        ("spn scanning followed by ticket extraction", STRONG),
    ),
    "T1557.001": (
        ("llmnr", CONCLUSIVE),
        ("nbt-ns poisoning", CONCLUSIVE),
        ("responder", MODERATE),
        ("ntlm relay", STRONG),
    ),
    # --- Discovery ------------------------------------------------------
    "T1082": (
        ("system information discovery", CONCLUSIVE),
        ("systeminfo", CONCLUSIVE),
        ("enumerated the host's os version", STRONG),
        ("collected hostname and os details", STRONG),
    ),
    "T1083": (
        ("file and directory discovery", CONCLUSIVE),
        ("enumerated directories", STRONG),
        ("recursively listed files", STRONG),
        ("searched the file system for documents", STRONG),
    ),
    "T1057": (
        ("process discovery", CONCLUSIVE),
        ("tasklist", CONCLUSIVE),
        ("enumerated running processes", CONCLUSIVE),
        ("process enumeration", CONCLUSIVE),
        ("enumerated processes", CONCLUSIVE),
        ("listed the running processes", CONCLUSIVE),
        ("ps -ef", STRONG),
    ),
    "T1016": (
        ("ipconfig", CONCLUSIVE),
        ("network configuration discovery", CONCLUSIVE),
        ("enumerated network adapters", STRONG),
        ("arp", MODERATE),
    ),
    "T1018": (
        ("remote system discovery", CONCLUSIVE),
        ("net view", CONCLUSIVE),
        ("scanned the internal subnet for hosts", STRONG),
        ("enumerated domain computers", STRONG),
    ),
    "T1087.002": (
        ("domain account discovery", CONCLUSIVE),
        ("net user /domain", CONCLUSIVE),
        ("enumerated domain accounts", CONCLUSIVE),
        ("queried active directory for users", STRONG),
    ),
    "T1069.002": (
        ("domain group discovery", CONCLUSIVE),
        ("net group \"domain admins\"", CONCLUSIVE),
        ("enumerated domain admin group membership", CONCLUSIVE),
    ),
    "T1518.001": (
        ("security software discovery", CONCLUSIVE),
        ("enumerated installed security products", CONCLUSIVE),
        ("checked which antivirus was running", CONCLUSIVE),
    ),
    "T1087.004": (
        ("cloud account discovery", CONCLUSIVE),
        ("enumerated the tenant's user list", CONCLUSIVE),
        ("listed users in the tenant directory", CONCLUSIVE),
        ("enumerated cloud accounts", CONCLUSIVE),
    ),
    "T1069": (
        ("permission groups discovery", CONCLUSIVE),
        ("reviewed group membership", STRONG),
        ("enumerated group membership", STRONG),
    ),
    "T1069.003": (
        ("cloud groups discovery", CONCLUSIVE),
        ("enumerated roles in the tenant", CONCLUSIVE),
    ),
    # --- Lateral Movement -----------------------------------------------
    "T1021.001": (
        ("remote desktop protocol", CONCLUSIVE),
        ("moved laterally over rdp", CONCLUSIVE),
        ("lateral movement over rdp", CONCLUSIVE),
        ("lateral movement via rdp", CONCLUSIVE),
        ("rdp session to", STRONG),
        ("interactive rdp logon", STRONG),
        ("mstsc", STRONG),
    ),
    "T1021.002": (
        ("admin shares", CONCLUSIVE),
        ("smb administrative share", CONCLUSIVE),
        ("copied the binary to admin$", CONCLUSIVE),
        ("c$ share", STRONG),
    ),
    "T1021.004": (
        ("moved laterally over ssh", CONCLUSIVE),
        ("ssh session to the next host", STRONG),
    ),
    "T1550.002": (
        ("pass the hash", CONCLUSIVE),
        ("pass-the-hash", CONCLUSIVE),
        ("authenticated using the ntlm hash", CONCLUSIVE),
    ),
    "T1570": (
        ("lateral tool transfer", CONCLUSIVE),
        ("copied the tooling to the remote host", STRONG),
        ("staged the binary on the file server", MODERATE),
    ),
    # --- Collection -----------------------------------------------------
    "T1560.001": (
        ("archived the data with", CONCLUSIVE),
        ("compressed into a rar archive", CONCLUSIVE),
        ("7-zip archive with a password", CONCLUSIVE),
        ("winrar", STRONG),
    ),
    "T1005": (
        ("collected data from the local system", CONCLUSIVE),
        ("harvested documents from the host", STRONG),
    ),
    "T1074.001": (
        ("staged the collected files", CONCLUSIVE),
        ("local staging directory", CONCLUSIVE),
        ("copied files to a temporary staging folder", CONCLUSIVE),
    ),
    "T1113": (
        ("screen capture", CONCLUSIVE),
        ("took screenshots", CONCLUSIVE),
        ("captured the desktop periodically", STRONG),
    ),
    "T1056.001": (
        ("keylogger", CONCLUSIVE),
        ("keylogging", CONCLUSIVE),
        ("captured keystrokes", CONCLUSIVE),
    ),
    "T1114.002": (
        ("remote email collection", CONCLUSIVE),
        ("collected data from the mailbox", CONCLUSIVE),
        ("harvested mail from the mailbox", CONCLUSIVE),
        ("downloaded the contents of the mailbox", CONCLUSIVE),
    ),
    "T1114.003": (
        ("email forwarding rule", CONCLUSIVE),
        ("mail forwarding rule", CONCLUSIVE),
        ("created a rule that copied all inbound messages", CONCLUSIVE),
        ("auto-forwarded mail to an external address", CONCLUSIVE),
    ),
    # --- Command and Control --------------------------------------------
    "T1071.001": (
        ("http for command and control", CONCLUSIVE),
        ("https beacon", CONCLUSIVE),
        ("c2 over https", CONCLUSIVE),
        ("beaconed to the c2 over http", STRONG),
        ("post requests to the c2", STRONG),
    ),
    "T1071.004": (
        ("dns tunneling", CONCLUSIVE),
        ("c2 over dns", CONCLUSIVE),
        ("txt records for command and control", CONCLUSIVE),
        ("dns queries encoding data", STRONG),
    ),
    "T1573.002": (
        ("tls-encrypted c2", CONCLUSIVE),
        ("asymmetric encryption for its channel", CONCLUSIVE),
        ("pinned certificate for c2", STRONG),
    ),
    "T1105": (
        ("ingress tool transfer", CONCLUSIVE),
        ("downloaded additional tooling", CONCLUSIVE),
        ("second-stage payload", STRONG),
        ("second stage payload", STRONG),
        ("downloaded a payload from", STRONG),
        ("certutil -urlcache", CONCLUSIVE),
        ("bitsadmin transfer", CONCLUSIVE),
        ("downloaded the next stage", STRONG),
        ("retrieved additional binaries from the c2", CONCLUSIVE),
    ),
    "T1090.003": (
        ("multi-hop proxy", CONCLUSIVE),
        ("routed through tor", STRONG),
        ("chained proxies to obscure", STRONG),
    ),
    "T1219": (
        ("remote access software", CONCLUSIVE),
        ("installed anydesk", CONCLUSIVE),
        ("teamviewer for persistence", CONCLUSIVE),
        ("legitimate rmm tool for access", STRONG),
    ),
    "T1102": (
        ("web service for command and control", CONCLUSIVE),
        ("used a legitimate cloud service as c2", CONCLUSIVE),
        ("c2 hosted on a pastebin", STRONG),
    ),
    "T1571": (
        ("non-standard port", CONCLUSIVE),
        ("https on port 8443", MODERATE),
        ("c2 on an unusual port", STRONG),
    ),
    # --- Exfiltration ---------------------------------------------------
    "T1041": (
        ("exfiltrated over the c2 channel", CONCLUSIVE),
        ("exfiltration over the existing command and control", CONCLUSIVE),
    ),
    "T1567.002": (
        ("exfiltrated to cloud storage", CONCLUSIVE),
        ("uploaded the archive to mega", CONCLUSIVE),
        ("exfiltrated to dropbox", CONCLUSIVE),
        ("uploaded to a google drive account", STRONG),
    ),
    "T1048.003": (
        ("exfiltrated over ftp", CONCLUSIVE),
        ("unencrypted exfiltration over a separate channel", CONCLUSIVE),
    ),
    # --- Impact ---------------------------------------------------------
    "T1486": (
        ("ransomware", STRONG),
        ("encrypted the files", CONCLUSIVE),
        ("ransom note", CONCLUSIVE),
        ("appended the extension", STRONG),
        ("data encrypted for impact", CONCLUSIVE),
        ("demanded payment for decryption", CONCLUSIVE),
    ),
    "T1490": (
        ("deleted volume shadow copies", CONCLUSIVE),
        ("vssadmin delete shadows", CONCLUSIVE),
        ("inhibit system recovery", CONCLUSIVE),
        ("disabled recovery mode", STRONG),
        ("bcdedit", STRONG),
    ),
    "T1489": (
        ("stopped the database service", CONCLUSIVE),
        ("service stop", STRONG),
        ("terminated backup services", CONCLUSIVE),
    ),
    "T1485": (
        ("data destruction", CONCLUSIVE),
        ("wiped the drives", CONCLUSIVE),
        ("overwrote files with random data", CONCLUSIVE),
    ),
    "T1657": (
        ("wire transfer fraud", CONCLUSIVE),
        ("financial theft", CONCLUSIVE),
        ("fraudulent invoice payment", STRONG),
    ),
}


@dataclass(frozen=True)
class CueHit:
    technique_id: str
    phrase: str
    strength: float
    start: int
    end: int
    matched_text: str


# Extra tokens tolerated between the first and last token of a cue match.
#
# Exact phrase matching is too brittle for real prose: "cleared the event logs"
# must still fire on "cleared the Windows event logs", and "compressed into a RAR
# archive" on "compressed the collected files into a RAR archive". Cues are
# therefore matched as proximity patterns — all tokens present inside a bounded
# window.
#
# The budget scales with cue length rather than being a flat constant. A long cue
# carries enough evidence that a few intervening words are harmless, but a
# two-token cue with a wide window degenerates into an OR: with a flat budget of
# 4, "enumerated directories" fired on "enumerated domain accounts and queried
# Active Directory", because "Active Directory" landed inside the window.
MAX_GAP = 4


def _gap_budget(n_tokens: int) -> int:
    return min(MAX_GAP, max(1, n_tokens - 1))


# Cue length at which token order is ignored. English passive voice reverses the
# order a cue is written in — "Backup services were terminated" for "terminated
# backup services", "Data was collected from the mailbox" for "collected data from
# the mailbox" — and enumerating the passive form of every cue is a losing game.
#
# Exactly three, not "three or fewer". Three content words inside a five-token
# window is strong evidence whichever order they arrive in. For a two-token cue,
# order is the *only* remaining discriminator, and dropping it is actively harmful:
# order-free matching made "service execution" fire on "remote code execution as
# the web service user", which is a different technique entirely.
UNORDERED_TOKENS = 3


def _cue_tokens(phrase: str) -> tuple[str, ...]:
    """Tokenize and stem a cue the same way the matcher treats report text."""
    from .text import token_spans

    return tuple(t.stemmed for t in token_spans(phrase))


_COMPILED: list[tuple[str, str, float, tuple[str, ...]]] = []
for _tid, _cues in CUES.items():
    for _phrase, _strength in _cues:
        _toks = _cue_tokens(_phrase)
        if _toks:
            _COMPILED.append((_tid, _phrase, _strength, _toks))
# Longest cue first: a hit on "dumped lsass" should suppress the bare "lsass".
_COMPILED.sort(key=lambda row: (-len(row[3]), -len(row[1])))


def _token_matches(text_token, cue_token: str) -> bool:
    return text_token.matches(cue_token)


def _find_ordered(tokens, cue_tokens: tuple[str, ...], from_idx: int):
    """Earliest ordered, in-window match of cue_tokens at or after from_idx.

    Returns (first_token_idx, last_token_idx) or None.
    """
    n = len(cue_tokens)
    limit = n + _gap_budget(n)
    for start in range(from_idx, len(tokens)):
        if not _token_matches(tokens[start], cue_tokens[0]):
            continue
        if n == 1:
            return start, start
        cursor = 1
        end = start
        for j in range(start + 1, min(len(tokens), start + limit)):
            if _token_matches(tokens[j], cue_tokens[cursor]):
                cursor += 1
                end = j
                if cursor == n:
                    return start, end
    return None


def _find_unordered(tokens, cue_tokens: tuple[str, ...], from_idx: int):
    """Earliest window containing every cue token, in any order.

    Greedy one-to-one assignment of cue tokens to distinct window positions, which
    is exact enough at these cue lengths and keeps a single repeated word from
    satisfying two cue tokens.
    """
    n = len(cue_tokens)
    limit = n + _gap_budget(n)
    for start in range(from_idx, len(tokens)):
        window = tokens[start : start + limit]
        if len(window) < n:
            break
        used: set[int] = set()
        for cue_token in cue_tokens:
            for i, tok in enumerate(window):
                if i not in used and _token_matches(tok, cue_token):
                    used.add(i)
                    break
            else:
                break
        else:
            positions = sorted(used)
            return start + positions[0], start + positions[-1]
    return None


def _find(tokens, cue_tokens: tuple[str, ...], from_idx: int):
    if len(cue_tokens) == UNORDERED_TOKENS:
        return _find_unordered(tokens, cue_tokens, from_idx)
    return _find_ordered(tokens, cue_tokens, from_idx)


def find_cues(text: str) -> list[CueHit]:
    """All cue hits in `text`, keeping the strongest per technique per region.

    Overlapping cues for the same technique are collapsed — "dumped LSASS memory"
    counts once, at its highest strength, not three times. Because _COMPILED is
    ordered longest-cue-first, the most specific phrasing claims the region.
    """
    from .text import token_spans

    tokens = token_spans(text)
    if not tokens:
        return []

    hits: list[CueHit] = []
    claimed: dict[str, list[tuple[int, int]]] = {}

    for tid, phrase, strength, cue_tokens in _COMPILED:
        cursor = 0
        while cursor < len(tokens):
            found = _find(tokens, cue_tokens, cursor)
            if found is None:
                break
            first, last = found
            start = tokens[first].start
            end = tokens[last].end
            regions = claimed.setdefault(tid, [])
            if not any(start < c_end and c_start < end for c_start, c_end in regions):
                regions.append((start, end))
                hits.append(
                    CueHit(
                        technique_id=tid,
                        phrase=phrase,
                        strength=strength,
                        start=start,
                        end=end,
                        matched_text=text[start:end],
                    )
                )
            cursor = first + 1

    hits.sort(key=lambda h: (h.start, -h.strength))
    return hits


def covered_techniques() -> frozenset[str]:
    return frozenset(CUES)


def cue_count() -> int:
    return sum(len(v) for v in CUES.values())
