"""Evidence completeness, never a Wi-Fi security rating."""


def evidence_quality(full=None, target_channel=None):
    if (full and full.get("assessment_mode") == "connected_only"
            and full["extensions"]["connected_assessment"]["projection"]["connected_security"]):
        return {"status": "PARTIAL_EVIDENCE", "target_observed": False, "passive_status": "unavailable",
                "missing": ["Passive Beacon or Probe Response evidence"],
                "next_step": "Review only the verified USB connection. Advertised security was not observed."}
    if not full or not full.get("advertised_security"):
        return {"status": "NO_EVIDENCE", "target_observed": False,
                "missing": ["Valid target Beacon or Probe Response"],
                "next_step": "Check USB adapter, target channel and capture duration."}
    variants = full["advertised_security"]
    missing = []
    for variant in variants:
        features = variant["features"]
        fields = ["privacy", "beacon_interval_tu"]
        if features["rsn_version"]["status"] == "known":
            fields += ["rsn_version", "group_cipher", "pairwise_ciphers", "akm_suites", "pmf_capable", "pmf_required"]
        elif features["wpa_version"]["status"] == "known":
            fields += ["wpa_group_cipher", "wpa_pairwise_ciphers", "wpa_akm_suites"]
        elif features["privacy"]["value"] is not False:
            missing.append("Security Information Elements not observed")
        missing.extend(name for name in fields if features[name]["status"] != "known")
        for name in fields:
            value = features[name].get("value")
            if isinstance(value, list) and any(suite.get("name") == "unknown" for suite in value if isinstance(suite, dict)):
                missing.append(f"Unrecognized suite in {name}")
    damaged = full["capture_metadata"].get("malformed_frames", 0) or full["capture_metadata"].get("truncated_frames", 0)
    advertisement_damage = full.get("extensions", {}).get("advertisement_damage")
    if advertisement_damage is not None:
        damaged = any(advertisement_damage.values())
    if damaged:
        missing.append("Untruncated, well-formed target frames")
    if target_channel is not None and full["target_network"].get("channel") != target_channel:
        missing.append("Observed channel does not match selected target channel; refresh scan")
    conflicts = full["conflicting_evidence"]
    status = "PARTIAL_EVIDENCE" if missing or conflicts else "EVIDENCE_READY"
    return {"status": status, "target_observed": True, "valid_advertisement_observed": True,
            "advertisement_count": sum(v["count"] for v in variants), "variant_count": len(variants),
            "conflict_count": len(conflicts), "duration_seconds": full["capture_metadata"].get("duration_seconds"),
            "target_channel": target_channel, "missing": sorted(set(missing)),
            "capture_limitations": full["capture_limitations"],
            "next_step": "Review variants; check adapter/channel or collect more." if status == "PARTIAL_EVIDENCE" else "Ready for evidence review; this is not a security verdict."}
