# METADATA
# title: Cloud Storage buckets use uniform bucket-level access
# description: >-
#   With uniform access, who can read a bucket is said in one place, its
#   IAM policy. Without it, every object can carry an ACL of its own, and
#   one object made public is found only by reading every object.
# custom:
#   nomos:
#     select: {class: Datastore, type: gcp_storage_bucket}
#     reads:
#       uniform_access: one
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Google Cloud Platform Foundation Benchmark, version: 3.0.0, recommendation: "5.2"}
package nomos.norms.gcp.bucket_uniform_access

deviation contains d if {
	input.item.attrs.uniform_access == false
	d := {"reason": "objects may carry ACLs of their own", "cites": ["uniform_access"]}
}
