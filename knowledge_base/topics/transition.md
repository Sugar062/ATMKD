# wifi.transition

**Technical concept.** A variant offering PSK and SAE can represent WPA3-Personal Transition.

**Security significance and limits.** The compatibility path permits PSK; base PMF advertised by the AP is capable and not required in the ordinary transition profile.

**Applicability and minimum evidence.** Require PSK and SAE in the same decoded RSN variant. Check MFPC/MFPR and consider effective profile, band and RSN overrides.

**Supported conclusion.** Describe both options and conditionally compare base bits to WPA3 v4.0 §2.3.

**Unsupported inference.** Do not pool choices from different variants, assume a downgrade occurred, or infer client state.

## Sources

- [Wi-Fi Alliance WPA3 Specification](https://www.wi-fi.org/system/files/WPA3%20Specification%20v4.0.pdf) · 4.0 (2026-10-21) · §§2.2–2.5, 3.2–3.5, 6.1 and 15 · published specification; verified publisher PDF
- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
