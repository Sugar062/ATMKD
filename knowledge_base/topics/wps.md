# wifi.wps

**Technical concept.** WPS attributes show advertised enrollment information.

**Security significance and limits.** CERT VU#723755 addresses the external PIN mechanism under specific conditions.

**Applicability and minimum evidence.** Require an actually decoded WPS attribute for advertisement claims; PIN exposure requires corroboration.

**Supported conclusion.** Report WPS advertisement and recommend verifying enrolment policy.

**Unsupported inference.** Do not infer an enabled registrar, PIN, exploitability or disabled WPS from absence.

## Sources

- [CERT/CC Wi-Fi Protected Setup PIN brute force vulnerability](https://www.kb.cert.org/vuls/id/723755) · VU#723755 (revised 2012-05-10) · Description, Impact and Solution · published historical vulnerability note
- [IEEE 802.11](https://standards.ieee.org/ieee/802.11/10548/) · 802.11-2024 · RSN element and robust management frame protection; clause numbering not independently verified · published base standard
