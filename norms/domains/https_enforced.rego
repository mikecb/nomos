# METADATA
# title: A site is served over HTTPS only, and says so
# description: >-
#   A site answers over HTTPS, redirects plain HTTP to it, never redirects
#   back, and sends Strict-Transport-Security with a max-age of a year or
#   more, so that a browser that has visited once does not try plain HTTP
#   again.
# custom:
#   nomos:
#     select: {class: Domain, where: {ours: true, web_applies: true}}
#     reads:
#       fqdn: one
#       web_finding: many
#     severity: medium
package nomos.norms.domains.https_enforced

# What robertparker reports by each check, at each level, that this norm
# holds against the domain. A check it ran and says nothing of was met.
reasons := {
	"web-https": {"failure": "the site does not serve HTTPS"},
	"web-https-redirect": {
		"failure": "HTTPS redirects to plain HTTP",
		"warning": "HTTP does not redirect to HTTPS",
	},
	"web-hsts": {"warning": "no Strict-Transport-Security, or a max-age under a year"},
}

deviation contains d if {
	some [check, level] in input.item.attrs.web_finding
	d := {"reason": reasons[check][level], "cites": ["web_finding"]}
}
