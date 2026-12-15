# wifi.rsn

**Technical concept.** The RSN element advertises cipher, AKM and capabilities.

**Security significance and limits.** Selectors use both an OUI and suite type; grouping fields preserves context.

**Applicability and minimum evidence.** Require decoded RSN fields and keep group, pairwise and group-management distinct.

**Supported conclusion.** Report decoded values and disagreements by variant.

**Unsupported inference.** Do not turn unsupported, malformed or absent fields into false or assume security defaults.

## Sources

- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
- [Wi-Fi Alliance WPA3 Specification](https://www.wi-fi.org/system/files/WPA3%20Specification%20v4.0.pdf) · 4.0 (2026-10-21) · §§2.2–2.5, 3.2–3.5, 6.1 and 15 · published specification; verified publisher PDF
