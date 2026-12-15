# wifi.wep

**Technical concept.** WEP is a legacy link protection scheme; recognized WEP40/WEP104 selectors are direct legacy indicators.

**Security significance and limits.** WEP does not provide adequate modern confidentiality or integrity.

**Applicability and minimum evidence.** Require a recognized WEP selector or independently verified WEP configuration.

**Supported conclusion.** Report the advertised legacy option and recommend migration.

**Unsupported inference.** Do not infer WEP solely from the Privacy bit or a missing RSN IE.

## Sources

- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
- [Canadian Centre for Cyber Security Wi-Fi Security](https://www.cyber.gc.ca/en/guidance/wi-fi-security-itsp80002/) · ITSP.80.002 (2022) · Wi-Fi encryption and authentication guidance · published operational guidance
- [NIST Establishing Wireless Robust Security Networks](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-97.pdf) · SP 800-97 (2007) · §§4.3.1–4.3.2 and §5.3 · withdrawn 2025-12-31; historical only
