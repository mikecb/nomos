package nomos.norms.unifi.wlan_encryption_test

import data.nomos.norms.unifi.wlan_encryption

wlan(attrs) := {"item": {"attrs": object.union({"ssid": "home", "security": "wpapsk", "wpa_mode": "wpa2", "encryption": "ccmp"}, attrs)}}

test_wpa2_with_ccmp_conforms if {
	count(wlan_encryption.deviation) == 0 with input as wlan({})
	count(wlan_encryption.deviation) == 0 with input as wlan({"security": "wpaeap"})
}

test_open_and_wep if {
	some d in wlan_encryption.deviation with input as wlan({"security": "open", "wpa_mode": null, "encryption": null})
	d.reason == "open: nothing it carries is encrypted"
	count(wlan_encryption.deviation) == 1 with input as wlan({"security": "open", "wpa_mode": null, "encryption": null})
	count(wlan_encryption.deviation) == 1 with input as wlan({"security": "wep", "wpa_mode": null, "encryption": null})
}

test_wpa1_and_tkip if {
	reasons := {d.reason | some d in wlan_encryption.deviation} with input as wlan({"wpa_mode": "auto", "encryption": "tkip"})
	reasons == {"accepts WPA version 1 (WPA mode auto)", "accepts TKIP (cipher tkip)"}
	count(wlan_encryption.deviation) == 1 with input as wlan({"wpa_mode": "wpa1"})
}

test_something_else if {
	some d in wlan_encryption.deviation with input as wlan({"security": "osen"})
	d.reason == "security osen, which is not WPA2 or WPA3"
}
