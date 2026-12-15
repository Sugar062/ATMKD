# wifi.cipher

**Technical concept.** Cipher selectors distinguish data confidentiality/integrity from group management protection.

**Security significance and limits.** CCMP/GCMP and legacy WEP/TKIP have different security properties; multiple offerings do not identify the selected one.

**Applicability and minimum evidence.** Use recognized OUI/type pairs and role-specific group/pairwise/management fields.

**Supported conclusion.** State advertised suite and legacy compatibility implications where supported.

**Unsupported inference.** Do not infer the negotiated cipher; an unknown selector is not weak or strong by default.

## Sources

- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
- [NIST Establishing Wireless Robust Security Networks](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-97.pdf) · SP 800-97 (2007) · §§4.3.1–4.3.2 and §5.3 · withdrawn 2025-12-31; historical only
- [Canadian Centre for Cyber Security Wi-Fi Security](https://www.cyber.gc.ca/en/guidance/wi-fi-security-itsp80002/) · ITSP.80.002 (2022) · Wi-Fi encryption and authentication guidance · published operational guidance
