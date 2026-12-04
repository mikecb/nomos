# METADATA
# title: Cloud Storage buckets are not public
# description: >-
#   A role given to allUsers lets anyone on the internet use it; one given
#   to allAuthenticatedUsers lets anyone with a Google account. Read from
#   the bucket's IAM policy and, where uniform access is off, its ACL.
# custom:
#   nomos:
#     select: {class: Datastore, type: gcp_storage_bucket}
#     reads:
#       public_to: many
#     severity: high
#     origin: cis
#     references:
#       - {benchmark: CIS Google Cloud Platform Foundation Benchmark, version: 3.0.0, recommendation: "5.1"}
package nomos.norms.gcp.bucket_public

deviation contains d if {
	some who in input.item.attrs.public_to
	d := {"reason": sprintf("public: %v", [who]), "cites": ["public_to"]}
}
