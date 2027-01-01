package nomos.norms.domains.dmarc_enforced_test

import data.nomos.norms.domains.dmarc_enforced

test_no_record if {
	got := dmarc_enforced.deviation with input as {"item": {"attrs": {"email_finding": [["dmarc-record", "failure"]]}}}
	got == {{"reason": "no DMARC record, or more than one", "cites": ["email_finding"]}}
}

test_monitoring if {
	got := dmarc_enforced.deviation with input as {"item": {"attrs": {"email_finding": [["dmarc-policy", "warning"], ["spf-all", "warning"]]}}}
	got == {{"reason": "the DMARC policy is none, or missing, which only monitors", "cites": ["email_finding"]}}
}

test_nothing_held_against_it if {
	count(dmarc_enforced.deviation) == 0 with input as {"item": {"attrs": {"email_finding": []}}}
	count(dmarc_enforced.deviation) == 0 with input as {"item": {"attrs": {"email_finding": [["dmarc-record", "info"], ["dmarc-reporting", "warning"], ["parked-dmarc", "warning"]]}}}
}
