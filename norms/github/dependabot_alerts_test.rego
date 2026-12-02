package nomos.norms.github.dependabot_alerts_test

import data.nomos.norms.github.dependabot_alerts

test_conforms if {
	count(dependabot_alerts.deviation) == 0 with input as {"item": {"attrs": {"dependabot_alerts": true}}}
}

test_deviates if {
	count(dependabot_alerts.deviation) == 1 with input as {"item": {"attrs": {"dependabot_alerts": false}}}
}
