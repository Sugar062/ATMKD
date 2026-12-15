# wifi.pmf

**Technical concept.** MFPC indicates capability and MFPR requirement in advertised RSN capabilities.

**Security significance and limits.** PMF covers selected robust management frames. Optional PMF leaves applicability dependent on profile and peer.

**Applicability and minimum evidence.** Use at least one decoded bit; require both and the effective profile for a profile comparison. WPA3 v4.0 §§2.2–2.5 and 15 cover distinct and override cases.

**Supported conclusion.** Describe known bits, including false, separately from unsupported or absent values.

**Unsupported inference.** Do not infer client PMF usage, protection of all management traffic or an attack.

## Sources

- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
- [Wi-Fi Alliance WPA3 Specification](https://www.wi-fi.org/system/files/WPA3%20Specification%20v4.0.pdf) · 4.0 (2026-10-21) · §§2.2–2.5, 3.2–3.5, 6.1 and 15 · published specification; verified publisher PDF
