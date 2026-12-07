# METADATA
# title: S3 buckets block public access
# description: >-
#   Each of S3's four public access blocks is on, for the bucket itself or
#   for its whole account, which covers every bucket in it. With a block
#   off, one policy or ACL is enough to make a bucket's contents public.
# custom:
#   nomos:
#     select: {class: Datastore, type: aws_s3_bucket}
#     reads:
#       block_public_acls: one
#       ignore_public_acls: one
#       block_public_policy: one
#       restrict_public_buckets: one
#     needs:
#       account:
#         follow: [part_of]
#         class: Account
#         reads: {block_public_acls: one, ignore_public_acls: one, block_public_policy: one, restrict_public_buckets: one}
#     severity: high
#     action: aws.s3.block_public_access
#     origin: cis
#     references:
#       - {benchmark: CIS Amazon Web Services Foundations Benchmark, version: 3.0.0, recommendation: "2.1.4"}
package nomos.norms.aws.bucket_public_access

blocks := ["block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"]

# On for the account, which covers this bucket.
account_blocks(b) if {
	some a in input.needs.account
	a.attrs[b] == true
}

deviation contains d if {
	some b in blocks
	input.item.attrs[b] == false
	not account_blocks(b)
	d := {"reason": sprintf("%v is off for the bucket and its account", [b]), "cites": [b, "needs.account"]}
}
