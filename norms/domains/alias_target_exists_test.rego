package nomos.norms.domains.alias_target_exists_test

import data.nomos.norms.domains.alias_target_exists

test_claimable if {
	got := alias_target_exists.deviation with input as {"item": {"attrs": {"dns_finding": [["dns-dangling", "failure"]]}}}
	got == {{"reason": "an alias points at a name that does not exist, where anyone can claim it", "cites": ["dns_finding"]}}
}

test_gone if {
	got := alias_target_exists.deviation with input as {"item": {"attrs": {"dns_finding": [["dns-caa", "warning"], ["dns-dangling", "warning"]]}}}
	got == {{"reason": "an alias points at a name that does not exist", "cites": ["dns_finding"]}}
}

test_nothing_held_against_it if {
	count(alias_target_exists.deviation) == 0 with input as {"item": {"attrs": {"dns_finding": []}}}
	count(alias_target_exists.deviation) == 0 with input as {"item": {"attrs": {"dns_finding": [["dns-dangling", "info"], ["dns-ns-count", "warning"]]}}}
}
