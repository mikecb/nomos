# METADATA
# title: A trail that is logging delivers what it records
# description: >-
#   CloudTrail keeps the last error it met delivering a trail's log files to
#   S3 until a delivery succeeds. A trail that is logging but cannot deliver
#   (its bucket gone, or no longer writable by CloudTrail) looks on and
#   keeps nothing. A logging trail with a delivery error deviates.
# custom:
#   nomos:
#     select: {class: Service, type: aws_cloudtrail_trail}
#     reads:
#       trail_name: one
#       logging: one
#       delivering: one
#       delivery_error: one
#     severity: high
package nomos.norms.aws.trail_delivers

deviation contains d if {
	input.item.attrs.logging == true
	input.item.attrs.delivering == false
	err := object.get(input.item.attrs, "delivery_error", null)
	d := {
		"reason": sprintf("logging, but its log files are not delivered: %v", [err]),
		"cites": ["delivering", "delivery_error"],
	}
}
