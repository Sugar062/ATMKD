# wifi.wpa3_personal

**Technical concept.** SAE-family RSN supports a WPA3-Personal candidate; only mode and compatibility have distinct requirements.

**Security significance and limits.** SAE improves password-authenticated key establishment; PMF and profile settings require separate checks.

**Applicability and minimum evidence.** Require SAE-family selector and inspect PSK coexistence and decoded PMF; confirm effective profile and overrides.

**Supported conclusion.** Compare the observed bits conditionally to the applicable WPA3-Personal requirements.

**Unsupported inference.** Do not infer certified WPA3-only, client negotiation or LOW risk from SAE alone.

## Sources

- [Wi-Fi Alliance WPA3 Specification](https://www.wi-fi.org/system/files/WPA3%20Specification%20v4.0.pdf) · 4.0 (2026-10-21) · §§2.2–2.5, 3.2–3.5, 6.1 and 15 · published specification; verified publisher PDF
- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
