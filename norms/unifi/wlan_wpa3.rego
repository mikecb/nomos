# METADATA
# title: WPA WLANs offer WPA3
# description: >-
#   WPA3 resists offline guessing of a passphrase and requires protected
#   management frames. A WLAN that offers it, alone or in transition mode
#   beside WPA2 for older clients, conforms; one that offers WPA2 only
#   deviates, at low severity, since WPA2 is still sound with a strong
#   passphrase. Open and WEP WLANs are the `wlan_encryption` norm's.
# custom:
#   nomos:
#     select: {class: Network, type: unifi_wlan, where: {enabled: true}}
#     reads:
#       ssid: one
#       security: one
#       wpa3: one
#     severity: low
package nomos.norms.unifi.wlan_wpa3

deviation contains d if {
	input.item.attrs.security in {"wpapsk", "wpaeap"}
	input.item.attrs.wpa3 == false
	d := {"reason": "WPA2 only: WPA3 is not offered", "cites": ["wpa3"]}
}
