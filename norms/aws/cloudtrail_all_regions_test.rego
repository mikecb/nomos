package nomos.norms.aws.cloudtrail_all_regions_test

import data.nomos.norms.aws.cloudtrail_all_regions

good := {"trail_name": "org", "logging": true, "multi_region": true, "records_management": true, "delivering": true}

failing := object.union(good, {"trail_name": "baseline", "delivering": false})

test_one_good_trail if {
	count(cloudtrail_all_regions.deviation) == 0 with input as {"needs": {"trails": [{"attrs": good}, {"attrs": failing}]}}
}

test_no_trail if {
	some d in cloudtrail_all_regions.deviation with input as {"needs": {"trails": []}}
	d.reason == "no trail records the account"
}

test_a_trail_that_does_not_deliver_does_not_count if {
	some d in cloudtrail_all_regions.deviation with input as {"needs": {"trails": [{"attrs": failing}]}}
	d.reason == "no trail records every region's management events: baseline is not delivering"
}

test_one_region_and_off if {
	some d in cloudtrail_all_regions.deviation with input as {"needs": {"trails": [{"attrs": object.union(good, {"multi_region": false, "logging": false})}]}}
	contains(d.reason, "records one region")
	contains(d.reason, "is not logging")
}

test_delivery_not_yet_read if {
	count(cloudtrail_all_regions.deviation) == 0 with input as {"needs": {"trails": [{"attrs": object.union(good, {"delivering": null})}]}}
}
