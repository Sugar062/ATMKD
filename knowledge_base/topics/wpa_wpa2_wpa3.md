# wifi.protocol

**Technical concept.** WPA and RSN are families of advertised security parameters.

**Security significance and limits.** Suite composition matters; an IE name alone does not identify a certification profile.

**Applicability and minimum evidence.** Use decoded WPA/RSN version or selectors from one advertisement variant.

**Supported conclusion.** Describe the advertised family and candidate modes.

**Unsupported inference.** Do not infer certification, negotiated security or a risk rating from a label.

## Sources

- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
- [Wi-Fi Alliance WPA3 Specification](https://www.wi-fi.org/system/files/WPA3%20Specification%20v4.0.pdf) · 4.0 (2026-10-21) · §§2.2–2.5, 3.2–3.5, 6.1 and 15 · published specification; verified publisher PDF
