# METADATA
# title: A name's certificate is valid, for that name, and not about to expire
# description: >-
#   The certificate a name serves is within its dates and not near their
#   end, names the host, and chains to a root browsers trust. Otherwise
#   visitors are warned away or, worse, taught to click through. As
#   robertparker saw it on the one address it reached; for a registrable
#   domain with no server of its own, that is the `www` name under it.
# custom:
#   nomos:
#     select: {class: Domain, where: {ours: true, tls_applies: true}}
#     reads:
#       fqdn: one
#       tls_finding: many
#     severity: high
package nomos.norms.domains.certificate_valid

# What robertparker reports by each check, at each level, that this norm
# holds against the domain. A check it ran and says nothing of was met.
reasons := {
	"tls-expiry": {
		"failure": "the certificate has expired, or is not yet valid",
		"warning": "the certificate expires soon",
	},
	"tls-hostname": {"failure": "the certificate is not valid for the name"},
	"tls-chain": {"failure": "the certificate does not chain to a trusted root"},
}

deviation contains d if {
	some [check, level] in input.item.attrs.tls_finding
	d := {"reason": reasons[check][level], "cites": ["tls_finding"]}
}
