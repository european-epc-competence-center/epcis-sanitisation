import importlib

import pytest
from fastapi.testclient import TestClient

from tests.smoke_test import EVENTS


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    import dead_drop.dead_drop
    import epcis_sanitiser.webservice
    importlib.reload(dead_drop.dead_drop)  # re-open the DBs in tmp_path
    with TestClient(importlib.reload(epcis_sanitiser.webservice).app) as client:
        yield client


def test_sanitise_xml_and_query(client):
    response = client.post("/sanitise_xml_event/", content=(EVENTS / "ReferenceEventHashAlgorithm.xml").read_bytes())
    assert response.status_code == 200
    event = response.json()["sanitised_events"][0]
    assert event["request_event_data_at"] == "https://discovery.epcat.de/dead_drop"
    assert event["sourceList"][0].endswith("?type=https://ns.gs1.org/cbv/SDT-owning_party")

    event_hash = event["eventId"].removeprefix("ni:///")
    assert "?ver=" in event_hash
    assert client.get("/event/" + event_hash).json() == [event]
    assert client.get("/event/" + event_hash.replace("?", "%3F")).json() == [event]
    epc_hash = event["epcList"][0].removeprefix("ni:///")
    assert client.get("/events_for_epc/" + epc_hash).json() == [event]
    assert client.get("/events_for_epc/sha-256;unknown").status_code == 404
    assert client.get("/db_dump").json() == [event]


def test_empty_xml_body(client):
    assert client.post("/sanitise_xml_event/").status_code == 400


def test_dead_drop_is_mounted(client):
    assert client.get("/dead_drop/docs").status_code == 200
    request = {"requesting": "some-epc-hash", "recipient": {"endpoint": "https://example.com"}}
    assert client.put("/dead_drop/request/", json=request).status_code == 200
    stored = client.get("/dead_drop/request/some-epc-hash").json()
    assert stored[0]["recipient"] == {"endpoint": "https://example.com", "protocol": None}
    assert stored[0]["valid_until"]
    assert client.get("/dead_drop/request/nobody").status_code == 404


def test_sanitise_json(client):
    document = {"type": "EPCISDocument", "schemaVersion": "2.0", "creationDate": "2020-03-03T13:07:51.709Z",
                "epcisBody": {"eventList": [{
                    "type": "ObjectEvent", "eventTime": "2020-03-04T11:00:30.000+01:00",
                    "eventTimeZoneOffset": "+01:00", "action": "OBSERVE",
                    "epcList": ["urn:epc:id:sscc:4012345.0000000111"],
                    "bizTransactionList": [{"type": "po", "bizTransaction": "urn:epc:id:gdti:0614141.00002.PO-123"}]}]}}
    event = client.post("/sanitise_json_event/", json=document).json()["sanitised_events"][0]
    assert event["eventType"] == "ObjectEvent"
    assert event["epcList"] == [
        "ni:///sha-256;34804e88a82336d9b12fe9ff567bd595a568f4970f187d1f401c51f8d83f8dd2"]  # sha256 of the EPC
    assert event["bizTransactionList"][0].endswith("?type=po")
