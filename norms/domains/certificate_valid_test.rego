package nomos.norms.domains.certificate_valid_test

import data.nomos.norms.domains.certificate_valid

test_expired if {
	got := certificate_valid.deviation with input as {"item": {"attrs": {"tls_finding": [["tls-expiry", "failure"]]}}}
	got == {{"reason": "the certificate has expired, or is not yet valid", "cites": ["tls_finding"]}}
}

test_expiring if {
	got := certificate_valid.deviation with input as {"item": {"attrs": {"tls_finding": [["tls-expiry", "warning"], ["tls-version", "info"]]}}}
	got == {{"reason": "the certificate expires soon", "cites": ["tls_finding"]}}
}

test_wrong_name if {
	got := certificate_valid.deviation with input as {"item": {"attrs": {"tls_finding": [["tls-hostname", "failure"]]}}}
	got == {{"reason": "the certificate is not valid for the name", "cites": ["tls_finding"]}}
}

test_nothing_held_against_it if {
	count(certificate_valid.deviation) == 0 with input as {"item": {"attrs": {"tls_finding": []}}}
	count(certificate_valid.deviation) == 0 with input as {"item": {"attrs": {"tls_finding": [["tls-version", "info"], ["tls-transparency", "warning"]]}}}
}
