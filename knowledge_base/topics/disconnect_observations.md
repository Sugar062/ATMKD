# wifi.disconnect_observations

A visible Deauthentication or Disassociation frame reports an event and possibly a decoded reason code. The observed code is a claim carried in the frame, not a verified cause, successful teardown, outage, spoofing event or attack. Protected bodies are excluded; the absence of an observation is not evidence of uninterrupted service.

## Sources

- [IEEE 802.11-2024](https://standards.ieee.org/ieee/802.11/10548/) · Management frame formats; clause numbers not independently verified
- [Wireshark WLAN field reference](https://www.wireshark.org/docs/dfref/w/wlan.html) · wlan.fixed.auth.alg, status_code, reason_code, category_code and action_code
