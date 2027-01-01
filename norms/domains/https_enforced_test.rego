package nomos.norms.domains.https_enforced_test

import data.nomos.norms.domains.https_enforced

test_plain if {
	got := https_enforced.deviation with input as {"item": {"attrs": {"web_finding": [["web-https", "failure"]]}}}
	got == {{"reason": "the site does not serve HTTPS", "cites": ["web_finding"]}}
}

test_no_redirect if {
	got := https_enforced.deviation with input as {"item": {"attrs": {"web_finding": [["web-https-redirect", "warning"], ["web-csp", "warning"]]}}}
	got == {{"reason": "HTTP does not redirect to HTTPS", "cites": ["web_finding"]}}
}

test_no_hsts if {
	got := https_enforced.deviation with input as {"item": {"attrs": {"web_finding": [["web-hsts", "warning"]]}}}
	got == {{"reason": "no Strict-Transport-Security, or a max-age under a year", "cites": ["web_finding"]}}
}

test_nothing_held_against_it if {
	count(https_enforced.deviation) == 0 with input as {"item": {"attrs": {"web_finding": []}}}
	count(https_enforced.deviation) == 0 with input as {"item": {"attrs": {"web_finding": [["web-hsts", "info"], ["web-csp", "warning"], ["web-referrer", "warning"]]}}}
}
