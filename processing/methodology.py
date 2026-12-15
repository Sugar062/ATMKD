"""Versioned assessment policy included in the model input."""

VERSION = "1.1.0"
RUBRIC = {
    "version": VERSION,
    "dimensions": ["advertised protocol and profile", "advertised AKM and cipher suites",
                   "management-frame protection", "legacy compatibility", "WPS evidence",
                   "risk scenario and applicability", "evidence coverage and uncertainty",
                   "conditional improvements"],
    "risk_levels": {
        "LOW": "Evidence supports a bounded minor configuration concern in the assessed scope. "
               "A modern protocol or absence of observed faults alone never establishes LOW.",
        "MEDIUM": "An observed configuration weakness materially reduces an applicable protection "
                  "under a plausible, stated scenario with bounded impact.",
        "HIGH": "Direct evidence establishes a serious applicable protection gap with a plausible, "
                "stated exposure and substantial impact within scope.",
    },
    "abstention": "Use INSUFFICIENT_EVIDENCE if no risk level is supported. Report coverage separately. "
                  "Never infer credential quality, firmware, PIN enrolment or client negotiation from Beacon.",
    "risk_basis": "Project policy informed by NIST SP 800-30 Rev. 1 tasks 2-4 through 2-6. "
                  "State likelihood and impact assumptions; these labels do not quantify risk.",
}
