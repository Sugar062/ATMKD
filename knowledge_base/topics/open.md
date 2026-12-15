# wifi.open

**Technical concept.** Traditional Open Wi-Fi provides no link-layer encryption.

**Security significance and limits.** Without link encryption, confidentiality relies on other layers; absence of authenticated link protection is scope-limited.

**Applicability and minimum evidence.** Require Privacy=false with no decoded WPA/RSN offering and intact advertisement evidence. Treat incomplete IEs as uncertain.

**Supported conclusion.** Describe a candidate traditional open advertisement and the link protection limitation.

**Unsupported inference.** Do not infer application plaintext, client use, or absence of OWE from incomplete evidence.

## Sources

- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
- [Canadian Centre for Cyber Security Wi-Fi Security](https://www.cyber.gc.ca/en/guidance/wi-fi-security-itsp80002/) · ITSP.80.002 (2022) · Wi-Fi encryption and authentication guidance · published operational guidance
- [IETF Opportunistic Wireless Encryption](https://www.rfc-editor.org/rfc/rfc8110.html) · RFC 8110 (2017) · §§4.2–4.5 and 5 · published Informational RFC
