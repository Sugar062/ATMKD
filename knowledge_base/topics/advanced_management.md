# evidence.advanced_management

The collector observes selected management metadata on one channel and one AP. An authentication algorithm, sequence and AP response status describe only an observed event. SAE can use nonzero protocol indications; failures are not estimates of account activity, credential quality or an attack. Visible SA Query category or action bytes do not prove PMF negotiation. No identities, transaction identifiers, authentication bodies, protected content or data frames are available. A request without a comparable advertised suite or PMF capability is a discrepancy for review, not proof of acceptance, downgrade, compromise or negotiation.

## Sources

- [IEEE 802.11-2024](https://standards.ieee.org/ieee/802.11/10548/) · Management frame formats; clause numbers not independently verified
- [Opportunistic Wireless Encryption](https://www.rfc-editor.org/rfc/rfc8110.html#section-4.3) · §§4.2–4.5; example of discovery, association and post-association as distinct stages
- [Wireshark WLAN field reference](https://www.wireshark.org/docs/dfref/w/wlan.html) · wlan.fixed.auth.alg, status_code, reason_code, category_code and action_code
