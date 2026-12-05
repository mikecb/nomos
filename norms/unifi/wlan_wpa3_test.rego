package nomos.norms.unifi.wlan_wpa3_test

import data.nomos.norms.unifi.wlan_wpa3

test_wpa2_only if {
	some d in wlan_wpa3.deviation with input as {"item": {"attrs": {"security": "wpapsk", "wpa3": false}}}
	d.reason == "WPA2 only: WPA3 is not offered"
}

test_wpa3_or_transition if {
	count(wlan_wpa3.deviation) == 0 with input as {"item": {"attrs": {"security": "wpapsk", "wpa3": true}}}
	count(wlan_wpa3.deviation) == 0 with input as {"item": {"attrs": {"security": "wpaeap", "wpa3": true}}}
}

test_open_is_not_asked_here if {
	count(wlan_wpa3.deviation) == 0 with input as {"item": {"attrs": {"security": "open", "wpa3": null}}}
}
