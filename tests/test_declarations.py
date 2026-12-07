"""Fixing at the source: a remediation as a pull request against the
declaration an item is built from (DESIGN 9.2, STACK 90)."""

from __future__ import annotations

import base64
from datetime import timedelta

from nomos import actuate, declarations, reconcile
from nomos.collect import github
from tests.test_actuate import CLOSED, NAME, S3, estate, observe, state, use  # noqa: F401
from tests.test_auth import issuer  # noqa: F401
from tests.test_github import api, said
from tests.test_rules import opa  # noqa: F401

TF = """# The site's bucket.
resource "aws_s3_bucket" "site" {
  bucket = "public" # served by the CDN
}

resource "aws_s3_bucket" "logs" {
  bucket = "${var.env}-logs"
}
"""


def b64(text):
    return base64.b64encode(text.encode()).decode()


def test_what_a_terraform_file_declares():
    assert declarations.declared(TF) == [("aws_s3_bucket", "public")]
    fixed = declarations.s3_block_public_access(TF, {"bucket": "public"})
    assert 'resource "aws_s3_bucket_public_access_block" "site"' in fixed
    assert "bucket = aws_s3_bucket.site.id" in fixed and fixed.count("= true") == 4
    assert fixed.startswith(TF[: TF.index('resource "aws_s3_bucket" "logs"')].rstrip())
    # Once is enough; a block already there is set, not added again.
    assert declarations.s3_block_public_access(fixed, {"bucket": "public"}) == fixed
    partial = fixed.replace("block_public_policy     = true", "block_public_policy = false")
    again = declarations.s3_block_public_access(partial, {"bucket": "public"})
    assert (
        "block_public_policy = true" in again
        and again.count("aws_s3_bucket_public_access_block") == 1
    )
    # Not declared here, or named only through a variable: not touched.
    assert declarations.s3_block_public_access(TF, {"bucket": "other"}) is None
    # Braces in strings and comments do not end a block.
    odd = 'resource "aws_s3_bucket" "x" {\n  bucket = "b" # }\n  tags = { a = "}" }\n}\n'
    assert declarations.declared(odd) == [("aws_s3_bucket", "b")]


def repository(**over):
    return api(**{
        "git/trees/main?recursive=1": {"tree": [
            {"type": "blob", "path": "infra/s3.tf"}, {"type": "blob", "path": "README.md"}]},
        "contents/infra/s3.tf?ref=main": {"content": b64(TF)},
    } | over)  # fmt: skip


def test_the_github_collector_reads_declarations():
    reading = github.read_repository(repository(), "acme", "shop")
    d = said(reading, "github:declaration:acme/shop:infra/s3.tf")
    assert d["declares"] == ["aws:s3_bucket:public"] and d["repository"] == ["acme/shop"]
    assert d["part_of"] == ["github:repo:acme/shop"]
    assert said(reading, "aws:s3_bucket:public") == {"s3_bucket": ["public"]}
    # A tree too big to read whole leaves what is declared unknown.
    big = github.read_repository(
        repository(**{"git/trees/main?recursive=1": {"tree": [], "truncated": True}}),
        "acme",
        "shop",
    )
    assert "declares" in big.uncovered


class GitHub:
    """acme/shop as the actuator's GitHub identity sees it."""

    def __init__(self, text=TF):
        self.text, self.branch, self.calls, self.pr = text, None, [], None

    def __call__(self, method, path, body=None):
        self.calls.append((method, path))
        base = "repos/acme/shop"
        if (method, path) == ("GET", base):
            return {"default_branch": "main"}
        if (method, path) == ("GET", f"{base}/contents/infra/s3.tf?ref=main"):
            return {"content": b64(self.text), "sha": "f1"}
        if (method, path) == ("GET", f"{base}/git/ref/heads/main"):
            return {"object": {"sha": "c1"}}
        if (method, path) == ("POST", f"{base}/git/refs"):
            assert body == {"ref": "refs/heads/nomos/remediation-1", "sha": "c1"} or body["sha"]
            return {}
        if (method, path) == ("PUT", f"{base}/contents/infra/s3.tf"):
            assert body["sha"] == "f1" and body["branch"].startswith("nomos/remediation-")
            self.branch = base64.b64decode(body["content"]).decode()
            return {}
        if (method, path) == ("POST", f"{base}/pulls"):
            self.pr = {"number": 7, "html_url": "https://github.com/acme/shop/pull/7",
                       "merged": False, "state": "open", "base": body["base"]}  # fmt: skip
            return self.pr
        if (method, path) == ("GET", f"{base}/pulls/7"):
            return self.pr
        if (method, path) == ("PATCH", f"{base}/pulls/7"):
            self.pr["state"] = body["state"]
            return self.pr
        if method == "DELETE":
            return {}
        raise AssertionError(f"unexpected {method} {path}")


def declared(store):  # noqa: F811
    github.collect(store, repository(), "acme", "shop")
    reconcile.reconcile(store)


def ask(store, issuer, f, **extra):  # noqa: F811
    return use(store, issuer, "dana", "request_remediation", finding=str(f), action=NAME,
               _actor="remediation-agent", **extra)  # fmt: skip


def approve(store, issuer, rid):  # noqa: F811
    got = use(store, issuer, "dana", "approve_remediation", remediation=rid, approve=True)
    assert got["state"] == "approved", got


def test_a_declared_bucket_is_fixed_by_a_pull_request(store, opa, estate, issuer):  # noqa: F811
    declared(store)
    (plan,) = use(store, issuer, "dana", "plan_remediation", finding=str(estate))["actions"]
    assert plan["source_first"] == {
        "declared_in": [{"repository": "acme/shop", "path": "infra/s3.tf"}],
        "pull_request": "would be opened",
    }
    assert "declaration" in plan["not_automatic"] or "not automatic" in plan["not_automatic"]
    r = ask(store, issuer, estate)
    assert r["via"] == "declaration"
    approve(store, issuer, r["remediation"])
    # Without a GitHub identity, nothing; AWS's is not used for it.
    s3, gh = S3(), GitHub()
    assert actuate.run(store, {"aws": s3})["held"] == 1 and not s3.calls
    assert actuate.run(store, {"aws": s3, "github": gh})["applied"] == 1
    assert not s3.calls and gh.pr["base"] == "main"
    assert gh.branch == declarations.s3_block_public_access(TF, {"bucket": "public"})
    got = use(store, issuer, "dana", "get_remediation", remediation=r["remediation"])
    assert got["steps"][-1]["pull_request"]["url"] == "https://github.com/acme/shop/pull/7"
    (record,) = store.conn.execute("SELECT record FROM change_record").fetchone()
    assert record["via"] == "declaration" and record["declared_in"][0]["path"] == "infra/s3.tf"
    # Merged and delivered: a collector sees it, and it is done.
    observe(store, opa, CLOSED)
    assert actuate.run(store, {"github": gh})["verified"] == 1


def test_a_pull_request_not_merged_in_time_is_closed(store, estate, issuer):  # noqa: F811
    declared(store)
    r = ask(store, issuer, estate)
    approve(store, issuer, r["remediation"])
    gh = GitHub()
    actuate.run(store, {"github": gh})
    store.clock.now += timedelta(days=8)
    assert actuate.run(store, {"github": gh})["undone"] == 1
    assert (
        gh.pr["state"] == "closed"
        and ("DELETE", f"repos/acme/shop/git/refs/heads/nomos/remediation-{r['remediation']}")
        in gh.calls
    )
    assert state(store, r["remediation"]) == "undone"


def test_merged_and_still_not_seen_is_for_a_person(store, estate, issuer):  # noqa: F811
    declared(store)
    r = ask(store, issuer, estate)
    approve(store, issuer, r["remediation"])
    gh = GitHub()
    actuate.run(store, {"github": gh})
    gh.pr["merged"] = True
    store.clock.now += timedelta(days=8)
    assert actuate.run(store, {"github": gh})["failed"] == 1
    got = actuate.get(store, r["remediation"])
    assert (
        got["state"] == "failed"
        and "delivery may not have applied" in got["steps"][-1]["detail"]["why"]
    )


def test_a_declaration_that_already_says_so(store, estate, issuer):  # noqa: F811
    declared(store)
    r = ask(store, issuer, estate)
    approve(store, issuer, r["remediation"])
    fixed = declarations.s3_block_public_access(TF, {"bucket": "public"})
    gh = GitHub(fixed)
    assert actuate.run(store, {"github": gh})["failed"] == 1 and gh.pr is None
    assert "delivery has not applied it" in actuate.get(store, r["remediation"])["steps"][-1][
        "detail"]["why"]  # fmt: skip


def test_live_on_a_declared_item_says_why_and_raises_the_pull_request_too(store, estate, issuer):  # noqa: E501, F811
    declared(store)
    got = ask(store, issuer, estate, live=True)
    assert got["error"] == "conflict" and "says why" in got["message"]
    r = ask(store, issuer, estate, live=True, why="public now; the pipeline is frozen")
    assert r["via"] == "live"
    approve(store, issuer, r["remediation"])
    s3, gh = S3(), GitHub()
    assert actuate.run(store, {"aws": s3, "github": gh})["applied"] == 1
    assert s3.blocked and gh.pr is not None
    step = actuate.get(store, r["remediation"])["steps"][-1]["detail"]
    assert step["declaration"]["pull_request"] == 7
