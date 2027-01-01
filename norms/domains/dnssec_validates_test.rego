package nomos.norms.domains.dnssec_validates_test

import data.nomos.norms.domains.dnssec_validates

test_broken_chain if {
	got := dnssec_validates.deviation with input as {"item": {"attrs": {"dns_finding": [["dnssec-chain", "failure"]]}}}
	got == {{"reason": "the chain of trust from the parent to the zone is broken", "cites": ["dns_finding"]}}
}

test_bad_signature if {
	got := dnssec_validates.deviation with input as {"item": {"attrs": {"dns_finding": [["dnssec-signature", "failure"]]}}}
	got == {{"reason": "the zone's signatures do not validate", "cites": ["dns_finding"]}}
}

test_nothing_held_against_it if {
	count(dnssec_validates.deviation) == 0 with input as {"item": {"attrs": {"dns_finding": []}}}
	count(dnssec_validates.deviation) == 0 with input as {"item": {"attrs": {"dns_finding": [["dnssec-status", "info"], ["dnssec-signature", "warning"]]}}}
}
