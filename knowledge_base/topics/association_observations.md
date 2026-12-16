# wifi.association_observations

Association and reassociation requests describe the information presented by a station. A response status describes only the observed response. A zero status does not establish key installation, successful authentication or protected traffic. Reassociation is distinct from a completed roam. Report requested AKM, pairwise cipher and PMF bits separately from AP advertisements and response metadata. Cite the exact event reference; negotiation is unknown in this collector.

## Sources

- [IEEE 802.11-2024](https://standards.ieee.org/ieee/802.11/10548/) · Management frame formats; clause numbers not independently verified
- [Opportunistic Wireless Encryption](https://www.rfc-editor.org/rfc/rfc8110.html#section-4.3) · §§4.2–4.5; example of discovery, association and post-association as distinct stages
- [Wireshark WLAN field reference](https://www.wireshark.org/docs/dfref/w/wlan.html) · wlan.fixed.auth.alg, status_code, reason_code, category_code and action_code
