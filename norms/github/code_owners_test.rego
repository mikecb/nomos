package nomos.norms.github.code_owners_test

import data.nomos.norms.github.code_owners

test_conforms if {
	count(code_owners.deviation) == 0 with input as {"item": {"attrs": {"has_codeowners": true}}}
}

test_deviates if {
	count(code_owners.deviation) == 1 with input as {"item": {"attrs": {"has_codeowners": false}}}
}
