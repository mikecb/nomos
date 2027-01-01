package nomos.norms.domains.spf_restricts_senders_test

import data.nomos.norms.domains.spf_restricts_senders

test_none if {
	got := spf_restricts_senders.deviation with input as {"item": {"attrs": {"email_finding": [["spf-record", "failure"]]}}}
	got == {{"reason": "no SPF record, or more than one", "cites": ["email_finding"]}}
}

test_neutral if {
	got := spf_restricts_senders.deviation with input as {"item": {"attrs": {"email_finding": [["spf-all", "warning"], ["dmarc-policy", "warning"]]}}}
	got == {{"reason": "the SPF record does not end in -all or ~all", "cites": ["email_finding"]}}
}

test_anyone if {
	got := spf_restricts_senders.deviation with input as {"item": {"attrs": {"email_finding": [["spf-all", "failure"]]}}}
	got == {{"reason": "the SPF record ends in +all, which lets anyone send", "cites": ["email_finding"]}}
}

test_nothing_held_against_it if {
	count(spf_restricts_senders.deviation) == 0 with input as {"item": {"attrs": {"email_finding": []}}}
	count(spf_restricts_senders.deviation) == 0 with input as {"item": {"attrs": {"email_finding": [["parked-spf", "warning"], ["spf-ptr", "warning"], ["dmarc-record", "failure"]]}}}
}
