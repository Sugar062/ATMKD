# wifi.wpa

**Technical concept.** Legacy WPA and TKIP can coexist with newer offerings.

**Security significance and limits.** TKIP is a legacy protection mechanism; compatibility allows a weaker option when offered.

**Applicability and minimum evidence.** Require decoded WPA IE or recognized TKIP selector within a variant.

**Supported conclusion.** Identify which legacy protocol or cipher is offered and its compatibility implications.

**Unsupported inference.** Do not infer a client chose TKIP or count a historical document as current policy.

## Sources

- [Canadian Centre for Cyber Security Wi-Fi Security](https://www.cyber.gc.ca/en/guidance/wi-fi-security-itsp80002/) · ITSP.80.002 (2022) · Wi-Fi encryption and authentication guidance · published operational guidance
- [NIST Establishing Wireless Robust Security Networks](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-97.pdf) · SP 800-97 (2007) · §§4.3.1–4.3.2 and §5.3 · withdrawn 2025-12-31; historical only
- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
