# METADATA
# title: A domain's SPF record says who may send its mail, and nobody else
# description: >-
#   Every registrable domain publishes one SPF record that works and ends in
#   -all or ~all, whether or not it sends mail: a domain without one can be
#   written as the sender by anyone. A record that cannot be evaluated (a
#   syntax error, an include that does not resolve, more than ten lookups)
#   protects as little as none.
# custom:
#   nomos:
#     select: {class: Domain, where: {ours: true, email_applies: true}}
#     reads:
#       fqdn: one
#       email_finding: many
#     severity: medium
package nomos.norms.domains.spf_restricts_senders

# What robertparker reports by each check, at each level, that this norm
# holds against the domain. A check it ran and says nothing of was met.
reasons := {
	"spf-record": {"failure": "no SPF record, or more than one"},
	"spf-all": {
		"failure": "the SPF record ends in +all, which lets anyone send",
		"warning": "the SPF record does not end in -all or ~all",
	},
	"spf-syntax": {"failure": "the SPF record has a syntax error"},
	"spf-include": {"failure": "the SPF record includes a domain with no SPF record"},
	"spf-lookups": {"failure": "the SPF record needs more than ten DNS lookups"},
}

deviation contains d if {
	some [check, level] in input.item.attrs.email_finding
	d := {"reason": reasons[check][level], "cites": ["email_finding"]}
}
