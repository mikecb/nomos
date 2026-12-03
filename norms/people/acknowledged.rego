# METADATA
# title: Required documents are accepted
# description: >-
#   Pallas asks each person in a document's audience to accept its current
#   version, reminds them, and tells their manager. Nomos reads whether they
#   have (Pallas's acknowledgements feed) so that a sub-control such as
#   "everyone with production access has accepted the access policy" is
#   checked like any other. A requirement deviates once it has gone unmet for
#   fourteen days, so that Pallas's own reminders come first, and conforms as
#   soon as it is met.
# custom:
#   nomos:
#     select: {class: Acknowledgement}
#     reads: {met: one, document: one, required_version: one, required_since: one}
#     today: true
#     severity: low
#     kind: unaccepted
#     persist: 0s
package nomos.norms.people.acknowledged

grace_days := 14

deviation contains d if {
	input.item.attrs.met == false
	waited := (time.parse_ns("2006-01-02", input.today) - time.parse_ns("2006-01-02", input.item.attrs.required_since)) / (((24 * 60) * 60) * 1000000000)
	waited >= grace_days
	d := {
		"reason": sprintf("version %v of %v is not accepted, %v days after it was required", [input.item.attrs.required_version, input.item.attrs.document, waited]),
		"cites": ["met", "required_since"],
	}
}
