# wifi.akm

**Technical concept.** AKM selectors identify advertised authentication and key-management options.

**Security significance and limits.** PSK, SAE, OWE and 802.1X differ in authentication assumptions; FT variants indicate mobility support.

**Applicability and minimum evidence.** Use recognized OUI/type and one variant at a time.

**Supported conclusion.** Describe offered options and plausible profiles with conditions.

**Unsupported inference.** Do not equate an offered AKM with an authentication exchange or negotiation outcome.

## Sources

- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
- [Wi-Fi Alliance WPA3 Specification](https://www.wi-fi.org/system/files/WPA3%20Specification%20v4.0.pdf) · 4.0 (2026-10-21) · §§2.2–2.5, 3.2–3.5, 6.1 and 15 · published specification; verified publisher PDF
- [IETF Opportunistic Wireless Encryption](https://www.rfc-editor.org/rfc/rfc8110.html) · RFC 8110 (2017) · §§4.2–4.5 and 5 · published Informational RFC
