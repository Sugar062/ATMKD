from collector.pipeline import Assessment


BSSID = "02:11:22:33:44:55"


def synthetic_row(number=1, subtype=8, pmfc="False", pmfr="False", akm="2", cipher="4", wps=False):
    row = {key: [value] for key, value in {
        "frame.number": str(number), "frame.time_epoch": str(1000 + number),
        "frame.cap_len": "128", "frame.len": "128", "wlan.bssid": BSSID,
        "wlan.ssid": "546573744150", "wlan.fc.type": "0",
        "wlan.fc.subtype": str(subtype), "wlan.fc.type_subtype": str(subtype),
        "wlan.fc.protected": "False", "wlan.fc.retry": "False",
        "wlan.fixed.capabilities.privacy": "True", "wlan.rsn.version": "1",
        "wlan.rsn.capabilities.mfpc": pmfc, "wlan.rsn.capabilities.mfpr": pmfr,
        "wlan.rsn.gcs.oui": "4012", "wlan.rsn.gcs.type": cipher,
        "wlan.rsn.pcs.oui": "4012", "wlan.rsn.pcs.type": cipher,
        "wlan.rsn.akms.oui": "4012", "wlan.rsn.akms.type": akm,
        "wlan.ds.current_channel": "1", "wlan_radio.frequency": "2412",
        "radiotap.dbm_antsignal": "-48",
    }.items()}
    if wps:
        row["wps.version"] = ["0x10"]
    return row


def synthetic_assessment(rows=None):
    return Assessment(rows or [synthetic_row()], mode="mock")
