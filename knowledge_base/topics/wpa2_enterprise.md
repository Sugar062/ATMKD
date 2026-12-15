# wifi.wpa2_enterprise

**Technical concept.** 802.1X-family RSN advertises an Enterprise authentication candidate.

**Security significance and limits.** Individual authentication can replace a shared key; security depends on EAP and validation policy.

**Applicability and minimum evidence.** Require recognized 802.1X-family AKM. Confirm exact mode with separate deployment evidence.

**Supported conclusion.** Describe Enterprise-compatible advertising and checks that need client/server evidence.

**Unsupported inference.** Do not infer EAP method, trust settings or certificate validation from an AKM selector.

## Sources

- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
- [Canadian Centre for Cyber Security Wi-Fi Security](https://www.cyber.gc.ca/en/guidance/wi-fi-security-itsp80002/) · ITSP.80.002 (2022) · Wi-Fi encryption and authentication guidance · published operational guidance
- [Wi-Fi Alliance WPA3 Specification](https://www.wi-fi.org/system/files/WPA3%20Specification%20v4.0.pdf) · 4.0 (2026-10-21) · §§2.2–2.5, 3.2–3.5, 6.1 and 15 · published specification; verified publisher PDF
