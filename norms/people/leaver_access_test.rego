package nomos.norms.people.leaver_access_test

import data.nomos.norms.people.leaver_access

path := {
	"far": {"label": "dir:lee", "class": "Person"},
	"items": ["dir:lee", "github:grant:acme/shop:lee", "github:repo:acme/shop"],
}

test_a_leaver_who_reaches_it_deviates if {
	some d in leaver_access.deviation with input as {"paths": {"leavers": [path]}}
	d.cites == ["paths.leavers"]
	contains(d.reason, "dir:lee has left")
}

test_no_path_conforms if {
	count(leaver_access.deviation) == 0 with input as {"paths": {"leavers": []}}
}
