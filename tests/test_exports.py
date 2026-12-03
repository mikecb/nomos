from __future__ import annotations

import io
import json
import re
from datetime import timedelta
from pathlib import Path

import jsonschema
import pytest

from nomos import answers, exports, feeds, rules
from tests.test_auth import AUD, issuer, principal  # noqa: F401
from tests.test_controls import FLAG_N, PRIVATE_N, bind, expectation, facts, read, shop  # noqa: F401
from tests.test_rules import opa  # noqa: F401
from tests.test_systems import G

SCHEMA = Path(__file__).parent / "data" / "oscal_1.1.3_assessment-results_schema.json"


def oscal_validator():
    """NIST's schema, with its Unicode classes (which Python's `re` lacks)
    written as their nearest Python equivalents."""
    text = SCHEMA.read_text()
    for prop, repl in ((r"\\p{L}", r"^\\W\\d_"), (r"\\p{N}", r"\\d")):
        text = text.replace(f"[{prop}", f"[{repl}")
        text = re.sub(rf"(?<!\[){re.escape(prop)}", lambda m, r=repl: f"[{r}]", text)
    return jsonschema.Draft7Validator(json.loads(text))


def errors(doc):
    return [f"{list(e.absolute_path)}: {e.message}" for e in oscal_validator().iter_errors(doc)]


@pytest.fixture
def estate(store, tmp_path, shop, issuer, opa):  # noqa: F811
    """CC-1 deviates (job is not ok), CC-3 conforms (repo is private), and
    CC-2 is bound to nothing."""
    read(
        store,
        tmp_path,
        expectation(shop, "CC-1", relevant=("Workload",)),
        expectation(shop, "CC-2", relevant=("Repository",)),
        expectation(
            shop, "CC-3", relevant=("Repository",), exception={"id": "EXC-9", "until": "2099-01-01"}
        ),  # fmt: skip
    )
    bind(store, issuer, "CC-1", "Workload", FLAG_N)
    bind(store, issuer, "CC-3", "Repository", PRIVATE_N)
    store.collect(G, ["s1"], facts(job_ok=False))
    rules.evaluate(store, opa)
    return shop


def test_control_results_are_a_valid_oscal_assessment(store, estate):
    doc = exports.oscal(store)
    assert errors(doc) == []
    (result,) = doc["assessment-results"]["results"]
    states = {f["target"]["target-id"]: f["target"]["status"]["state"] for f in result["findings"]}
    assert states == {"CC-1": "not-satisfied", "CC-3": "satisfied"}
    # Unbound is neither, so not a finding, and is still said.
    assert "CC-2: unbound" in result["remarks"]
    assert {p["remarks"]: p["value"] for p in result["props"]} == {
        f"{estate} CC-1": "deviates", f"{estate} CC-2": "unbound", f"{estate} CC-3": "conforms",
    }  # fmt: skip
    (cc1,) = [f for f in result["findings"] if f["target"]["target-id"] == "CC-1"]
    (obs,) = [o for o in result["observations"] if o["uuid"] ==
              cc1["related-observations"][0]["observation-uuid"]]  # fmt: skip
    assert any(p["name"] == "finding" for p in obs["props"])
    (cc3,) = [f for f in result["findings"] if f["target"]["target-id"] == "CC-3"]
    assert {"name": "exception", "ns": exports.NS, "value": "EXC-9"} in cc3["props"]
    controls = result["reviewed-controls"]["control-selections"][0]["include-controls"]
    assert [c["control-id"] for c in controls] == ["CC-1", "CC-2", "CC-3"]
    # The same position gives the same document.
    assert exports.oscal(store) == doc


def test_oscal_as_of_a_time_before_anything(store, estate):
    doc = exports.oscal(store, store.clock() - timedelta(days=365))
    assert errors(doc) == []
    (result,) = doc["assessment-results"]["results"]
    assert "findings" not in result and "observations" not in result


# The attributes OCSF 1.4.0 requires of a Compliance Finding (class 2003),
# read from ocsf-schema v1.4.0: base_event, finding, compliance_finding,
# and the objects they require.
OCSF_REQUIRED = {
    "": ["activity_id", "category_uid", "class_uid", "metadata", "severity_id", "time",
         "type_uid", "finding_info", "compliance"],
    "metadata": ["product", "version"],
    "finding_info": ["uid"],
    "compliance": ["standards"],
}  # fmt: skip


def check_ocsf(event):
    for path, names in OCSF_REQUIRED.items():
        obj = event[path] if path else event
        for name in names:
            assert obj.get(name) not in (None, "", []), f"{path}.{name}"
    assert (event["category_uid"], event["class_uid"]) == (2, 2003)
    assert event["type_uid"] == 200300 + event["activity_id"]
    assert event["activity_id"] in (1, 2, 3) and event["status_id"] in (1, 2, 3, 4)
    assert event["severity_id"] in (2, 3, 4, 5) and isinstance(event["time"], int)
    assert event["compliance"]["status_id"] in (1, 3)


def test_findings_are_ocsf_compliance_findings(store, estate, opa):  # noqa: F811
    (event,) = exports.ocsf(store)
    check_ocsf(event)
    assert (event["activity_id"], event["status_id"], event["severity_id"]) == (1, 1, 4)
    assert event["compliance"]["requirements"] == ["CC-1"]
    assert event["compliance"]["status_id"] == 3
    assert {"uid": estate, "type": "System"} in event["resources"]
    assert event["finding_info"]["types"] == ["deviating"]

    fid = feeds.unb32(event["finding_info"]["uid"].removeprefix("fnd_"))
    answers.acknowledge(store, fid, answers.item_owner(store, fid))
    (event,) = exports.ocsf(store)
    assert (event["activity_id"], event["status_id"]) == (2, 2)

    # Fixed: closed, and the control passes.
    store.collect(G, ["s1"], facts())
    rules.evaluate(store, opa)
    (event,) = exports.ocsf(store)
    check_ocsf(event)
    assert (event["activity_id"], event["status_id"], event["compliance"]["status_id"]) == (3, 4, 1)


def test_exports_are_read_by_whoever_reads_the_feed(store, estate):
    app = feeds.app(store, {"pallas": {"control-results"}, "aletheia": {"findings"}})

    def get(path, token):
        seen = {}
        body = app(
            {"REQUEST_METHOD": "GET", "PATH_INFO": path, "QUERY_STRING": "",
             "HTTP_AUTHORIZATION": f"Bearer {token}", "wsgi.input": io.BytesIO()},
            lambda status, headers: seen.update(status=status),
        )  # fmt: skip
        return seen["status"], b"".join(body)

    status, body = get("/exports/v1/oscal", "pallas")
    assert status == "200 OK" and errors(json.loads(body)) == []
    assert get("/exports/v1/ocsf", "pallas")[0] == "403 Forbidden"
    status, body = get("/exports/v1/ocsf", "aletheia")
    assert status == "200 OK" and len(body.splitlines()) == 1
    assert get("/exports/v1/ocsf", "nobody")[0] == "401 Unauthorized"
    assert get("/exports/v1/pdf", "pallas")[0] == "404 Not Found"
