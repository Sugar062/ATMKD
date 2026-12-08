"""The 18 approved rules; severity is project policy, references supply rationale."""
CRITERIA_VERSION = "0.2-approved"
RISK_POLICY_VERSION = "0.2-approved-medium"

# suffix, criterion, mode, finding type, issue group, title, recommendation, source IDs
RULES = [
    ("OPEN-001", "C-OPEN", "Q", "requirement", "unencrypted_link", "Link encryption present", "Use suitable link encryption; consider OWE for public access.", ["RFC-8110", "LOCAL-08"]),
    ("OWE-001", "C-OPEN", "Q", "observation", None, "OWE properties", "OWE encrypts the wireless link without authenticating the access point; retain application security.", ["RFC-8110"]),
    ("PROT-001", "C-PROT", "Q", "requirement", "legacy_link", "WEP offered", "Replace WEP with a supported modern security configuration.", ["NIST-97"]),
    ("PROT-002", "C-PROT", "Q", "requirement", "legacy_link", "WPA1 offered", "Remove WPA1 compatibility after migrating clients.", ["NIST-97", "WFA-WPA3-V4"]),
    ("ENC-001", "C-ENC", "Q", "requirement", "legacy_link", "Legacy data cipher", "Remove WEP/TKIP from all pairwise and group data cipher options.", ["NIST-97", "WFA-WPA3-V4"]),
    ("ENC-002", "C-ENC", "Q", "observation", None, "Modern cipher observation", "Modern advertised ciphers alone do not establish overall network security.", ["WFA-WPA3-V4"]),
    ("MODE-001", "C-AUTH", "A", "requirement", "authentication_policy", "WPA3-only policy", "If WPA3-only is required, migrate clients and remove WPA2 fallback.", ["WFA-WPA3-V4"]),
    ("PMF-001", "C-PMF", "Q", "requirement", "required_pmf", "Required PMF by supported mode", "Configure PMF according to the supported WPA3 mode and client compatibility.", ["WFA-WPA3-V4"]),
    ("PMF-002", "C-PMF", "Q", "hardening", None, "WPA2 PMF improvement", "Enable or require PMF when WPA2 clients support it; optional PMF is not a universal WPA2 failure.", ["WFA-SEC"]),
    ("WPS-001", "C-WPS", "A", "requirement", "wps_pin", "PIN registrar policy", "Disable the WPS external PIN registrar when it is not required.", ["CERT-WPS"]),
    ("WPS-002", "C-WPS", "Q", "observation", None, "WPS advertisement", "Verify PIN registrar settings in the router; WPS advertisement alone does not prove PIN is enabled.", ["CERT-WPS"]),
    ("PASS-001", "C-PASS", "A", "requirement", "wifi_password_policy", "Shared Wi-Fi password policy", "Project policy: unique/nondefault passphrase, declared minimum 12 characters, avoid common patterns. Do not enter the actual password.", ["NIST-153", "ASUS-ADMIN-V02"]),
    ("ADMIN-001", "C-ADMIN", "A", "requirement", "administrator_access", "Administrator access policy", "Project policy: replace shared public factory credentials and prefer HTTPS for the local web interface.", ["NIST-153", "ASUS-ADMIN-V02"]),
    ("ADMIN-002", "C-FW", "A", "requirement", "security_maintenance", "Security maintenance", "Apply pending security updates or replace unsupported equipment after checking vendor status.", ["NIST-153"]),
    ("ISO-001", "C-ISO", "A", "requirement", "guest_separation", "Guest/internal separation", "Separate guest access from internal resources when guest networking is enabled.", ["NIST-153"]),
    ("ISO-002", "C-ISO", "A", "requirement", "client_isolation_policy", "Client isolation policy", "Enable client isolation when required by the intended untrusted-client context.", ["NIST-153"]),
    ("REMOTE-001", "C-REMOTE", "A", "requirement", "wan_administration", "WAN administration scope", "Disable unnecessary WAN administration; restrict source access when it is needed.", ["ASUS-ADMIN-V02", "NIST-153"]),
    ("ENT-001", "C-ENT", "A", "requirement", "enterprise_validation", "Enterprise server validation", "Configure EAP server certificate validation and appropriate server trust restrictions on clients.", ["WFA-WPA3-V4", "LOCAL-08"]),
]
CRITERIA = {key: {"criterion_id": key, "rule_ids": ["WIFI-" + r[0] for r in RULES if r[1] == key]}
            for key in ("C-OPEN", "C-PROT", "C-AUTH", "C-ENC", "C-PMF", "C-WPS", "C-PASS", "C-ADMIN", "C-FW", "C-ISO", "C-REMOTE", "C-ENT")}
