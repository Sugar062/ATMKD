# wifi.wpa2_personal

**Technical concept.** An RSN PSK offer is compatible with WPA2-Personal.

**Security significance and limits.** CCMP and PSK can provide protected links; real assurance depends on credential policy and clients.

**Applicability and minimum evidence.** Require recognized PSK-family selector in RSN and review competing selectors per variant.

**Supported conclusion.** Describe PSK and advertised cipher options; recommend context-appropriate hardening.

**Unsupported inference.** Do not infer password strength, uniqueness, negotiated suite or certification.

## Sources

- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
- [Canadian Centre for Cyber Security Wi-Fi Security](https://www.cyber.gc.ca/en/guidance/wi-fi-security-itsp80002/) · ITSP.80.002 (2022) · Wi-Fi encryption and authentication guidance · published operational guidance
