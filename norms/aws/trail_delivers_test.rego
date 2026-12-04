package nomos.norms.aws.trail_delivers_test

import data.nomos.norms.aws.trail_delivers

test_logging_and_not_delivering if {
	some d in trail_delivers.deviation with input as {"item": {"attrs": {"logging": true, "delivering": false, "delivery_error": "NoSuchBucket"}}}
	d.reason == "logging, but its log files are not delivered: NoSuchBucket"
}

test_delivering if {
	count(trail_delivers.deviation) == 0 with input as {"item": {"attrs": {"logging": true, "delivering": true, "delivery_error": null}}}
}

test_stopped_is_not_asked_here if {
	count(trail_delivers.deviation) == 0 with input as {"item": {"attrs": {"logging": false, "delivering": false}}}
}
