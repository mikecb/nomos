# METADATA
# title: Storage account keys are made again within ninety days
# description: >-
#   An account key opens everything in the account, and works wherever it
#   was copied. Making it again bounds how long a leaked copy is useful.
#   Azure has recorded when a key was made only since late 2021; a key with
#   no date has not been made again since then.
# custom:
#   nomos:
#     select: {class: Datastore, type: azure_storage_account}
#     reads:
#       key1_created: one
#       key2_created: one
#     today: true
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Microsoft Azure Foundations Benchmark, version: 3.0.0, recommendation: "4.4"}
package nomos.norms.azure.storage_key_age

max_days := 90

day := ((24 * 60) * 60) * 1000000000

keys := ["key1_created", "key2_created"]

deviation contains d if {
	some k in keys
	made := input.item.attrs[k]
	made != null
	age := (time.parse_ns("2006-01-02", input.today) - time.parse_ns("2006-01-02", made)) / day
	age > max_days
	d := {"reason": sprintf("%v made %v days ago, more than %v", [trim_suffix(k, "_created"), age, max_days]), "cites": [k]}
}

deviation contains d if {
	some k in keys
	input.item.attrs[k] == null
	d := {"reason": sprintf("%v has no date: not made again since Azure began recording it", [trim_suffix(k, "_created")]), "cites": [k]}
}
