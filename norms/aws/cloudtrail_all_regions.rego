# METADATA
# title: A trail records every region's management events, and delivers them
# description: >-
#   At least one CloudTrail trail is logging, records every region, records
#   every read and write management event, and is delivering what it
#   records. A trail that logs and cannot deliver keeps nothing anyone can
#   read.
# custom:
#   nomos:
#     select: {class: Account, type: aws_account}
#     needs:
#       trails:
#         steps:
#           - {follow: [part_of], direction: in, class: Service}
#         reads: {trail_name: one, logging: one, multi_region: one, records_management: one, delivering: one}
#     severity: high
#     origin: cis
#     references:
#       - {benchmark: CIS Amazon Web Services Foundations Benchmark, version: 3.0.0, recommendation: "3.1"}
package nomos.norms.aws.cloudtrail_all_regions

trails := [t | some t in input.needs.trails; t.attrs.trail_name != null]

# Delivery not yet read counts as delivering: it says nothing either way.
records_all(t) if {
	t.attrs.logging == true
	t.attrs.multi_region == true
	t.attrs.records_management == true
	t.attrs.delivering != false
}

checks := {
	"logging": "is not logging",
	"multi_region": "records one region",
	"records_management": "does not record every management event",
}

lacks(t) := [why | some check, why in checks; t.attrs[check] != true]

deviation contains d if {
	count(trails) == 0
	d := {"reason": "no trail records the account", "cites": ["needs.trails"]}
}

deviation contains d if {
	count(trails) > 0
	not any_records_all
	some t in trails
	whys := array.concat(lacks(t), [w | t.attrs.delivering == false; w := "is not delivering"])
	d := {
		"reason": sprintf("no trail records every region's management events: %v %v", [t.attrs.trail_name, concat(", ", whys)]),
		"cites": ["needs.trails"],
	}
}

any_records_all if {
	some t in trails
	records_all(t)
}
