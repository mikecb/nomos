# METADATA
# title: WLANs are encrypted, with WPA2 at least
# description: >-
#   An open WLAN carries everything in the clear to anyone in range, and WEP,
#   WPA (version 1) and TKIP are broken. Each WLAN that is on uses WPA2 or
#   WPA3, personal or enterprise, with CCMP and without TKIP. WPA2 alone
#   conforms here; whether WPA3 is offered is the `wlan_wpa3` norm's.
# custom:
#   nomos:
#     select: {class: Network, type: unifi_wlan, where: {enabled: true}}
#     reads:
#       ssid: one
#       security: one
#       wpa_mode: one
#       encryption: one
#     severity: high
package nomos.norms.unifi.wlan_encryption

wpa := {"wpapsk", "wpaeap"}

deviation contains d if {
	input.item.attrs.security == "open"
	d := {"reason": "open: nothing it carries is encrypted", "cites": ["security"]}
}

deviation contains d if {
	input.item.attrs.security == "wep"
	d := {"reason": "WEP, which is broken", "cites": ["security"]}
}

deviation contains d if {
	not input.item.attrs.security in ({"open", "wep"} | wpa)
	d := {"reason": sprintf("security %v, which is not WPA2 or WPA3", [input.item.attrs.security]), "cites": ["security"]}
}

# UniFi's `auto` WPA mode accepts WPA (version 1) beside WPA2.
deviation contains d if {
	input.item.attrs.security in wpa
	input.item.attrs.wpa_mode in {"wpa1", "auto"}
	d := {"reason": sprintf("accepts WPA version 1 (WPA mode %v)", [input.item.attrs.wpa_mode]), "cites": ["wpa_mode"]}
}

# UniFi's `auto` cipher accepts TKIP beside CCMP.
deviation contains d if {
	input.item.attrs.security in wpa
	input.item.attrs.encryption in {"tkip", "auto"}
	d := {"reason": sprintf("accepts TKIP (cipher %v)", [input.item.attrs.encryption]), "cites": ["encryption"]}
}
