# METADATA
# title: S3 buckets refuse requests not made over TLS
# description: >-
#   S3 accepts plain HTTP unless a bucket's policy refuses it. Without that,
#   a client that is misconfigured, or tricked, sends data and credentials
#   in the clear.
# custom:
#   nomos:
#     select: {class: Datastore, type: aws_s3_bucket}
#     reads:
#       denies_insecure_transport: one
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Amazon Web Services Foundations Benchmark, version: 3.0.0, recommendation: "2.1.1"}
package nomos.norms.aws.bucket_transport

deviation contains d if {
	input.item.attrs.denies_insecure_transport == false
	d := {"reason": "its policy does not refuse requests made without TLS", "cites": ["denies_insecure_transport"]}
}
