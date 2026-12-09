"""

.. module:: webservice
   :synopsis: Webservice to calculate sanitised EPCIS events
              https://github.com/european-epc-competence-center/epcis-sanitisation

.. moduleauthor:: Sebastian Schmittner <sebastian.schmittner@eecc.de>

Copyright 2021 Sebastian Schmittner

This program is free software: you can redistribute it and/or modify
it under the terms given in the LICENSE file.

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the LICENSE
file for details.

"""

import logging
import os

from epcis_event_hash_generator import json_to_py, xml_to_py
from epcis_event_hash_generator.file_document_loader import file_document_loader
from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse
from pyld import jsonld
from pyld.jsonld import JsonLdError
from tinydb import TinyDB

from dead_drop.dead_drop import app as dead_drop_app
from epcis_sanitiser import load_config, sanitiser

# Configuration via environment variables (see README)
DATA_DIR = os.environ.get("DATA_DIR", ".")
HASH_ALGORITHM = os.environ.get("HASH_ALGORITHM", "sha256")
DEAD_DROP_URL = os.environ.get("DEAD_DROP_URL", "")
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

# fields that hold lists of (hashed) EPCs, searched by /events_for_epc
EPC_LIST_FIELDS = ("epcList", "inputEPCList", "outputEPCList", "childEPCs",
                   "quantityList", "childQuantityList", "inputQuantityList", "outputQuantityList")

# JSON-LD contexts that may be referenced by posted documents. The hash generator ships them, so they are resolved
# offline. Any other remote context is refused: fetching it would let clients make the server send requests (SSRF)
# and block the event loop while waiting for the response.
ALLOWED_JSONLD_CONTEXTS = frozenset({
    "https://ref.gs1.org/standards/epcis/2.0.0/epcis-context.jsonld",
    "https://gs1.github.io/EPCIS/epcis-context.jsonld",
})
_load_bundled_context = file_document_loader(timeout=10)


def _load_allowed_context(url, options=None):
    if url not in ALLOWED_JSONLD_CONTEXTS:
        raise JsonLdError("Remote JSON-LD context {} is not supported".format(url), "jsonld.LoadDocumentError")
    return _load_bundled_context(url, options or {})


logging.basicConfig(level=LOG_LEVEL, format="%(asctime)s %(funcName)s (%(lineno)d) [%(levelname)s]: %(message)s")
sanitiser.hash_function(HASH_ALGORITHM)  # fail at startup on an unsupported algorithm
jsonld.set_document_loader(_load_allowed_context)
CONFIG = load_config(os.environ.get("SANITISATION_CONFIG_FILE"))
db = TinyDB(os.path.join(DATA_DIR, "db.json"))

app = FastAPI(
    title="EPCIS Sanitisation Demonstration API",
    version="2.0.0",
    description="This is a Webservice to calculate "
    "<a href='https://github.com/european-epc-competence-center/epcis-sanitisation'>sanitised EPCIS events</a>. "
    "The dead drop is served under <a href='dead_drop/docs'>/dead_drop</a>.",
)
app.mount("/dead_drop", dead_drop_app)

# Endpoints are async on purpose: they run one at a time on the event loop, since TinyDB is not thread safe.


@app.get("/", include_in_schema=False)
async def redirect_to_docs():
    return RedirectResponse("docs")


@app.get("/db_dump")
async def get_all_sanitised_event():
    """
    Get a complete DB dump including ALL events.
    This should only be used for debugging purposes, since no pagination is implemented.
    """
    return db.all()


@app.get("/event/{eventHash}")
async def get_sanitised_event(eventHash: str):
    """
    Takes the eventID without the ni:/// prefix and returns the matching
    sanitised event, if any. Query parameters of the ID (like ?ver=CBV2.0) are ignored,
    since an unencoded '?' in the URL ends the path.
    """
    eventId = "ni:///" + eventHash.split("?")[0]
    logging.debug("looking for event %s", eventId)
    events = db.search(lambda event: event.get("eventId", "").split("?")[0] == eventId)
    if events:
        return events

    raise HTTPException(status_code=404, detail="No event with id {} found".format(eventId))


@app.get("/events_for_epc/{epcHash}")
async def get_sanitised_event_by_epc(epcHash: str):
    """
    Takes the epc NI without the ni:/// prefix and returns all matching
    sanitised events, if any.
    This lookup scans in epc, input, output, child and parent list,
    as well as in the child, input and output quantity lists.
    """
    epc = "ni:///" + epcHash
    logging.debug("looking for event with epc %s", epc)
    events = db.search(lambda event: event.get("parentID") == epc
                       or any(epc in event.get(field, ()) for field in EPC_LIST_FIELDS))
    if events:
        return events

    raise HTTPException(status_code=404, detail="No event with id {} found".format(epcHash))


@app.post("/sanitise_json_event/")
async def sanitise_and_store_json_event(json_events: dict = Body(...)):
    """
    Post an epcis event in JSON format to store a sanitised version.
    """
    logging.debug("Sanitising JSON events %s", json_events)
    try:
        events = json_to_py.event_list_from_epcis_document_json(json_events)
    except JsonLdError as error:
        raise HTTPException(status_code=400, detail=str(error))
    return _sanitise_and_store_events(events)


@app.post("/sanitise_xml_event/", openapi_extra={"requestBody": {
    "content": {"application/xml": {"schema": {"title": "XML EPCIS Document", "type": "string"}}},
    "required": True}})
async def sanitise_and_store_xml_event(request: Request):
    """
    Post an epcis event in XML format to store a sanitised + hashed version in the discovery service.
    Also returns the stored data.
    """
    body = await request.body()
    if not body:
        raise HTTPException(status_code=400, detail="Expecting XML Body")

    xml_doc = body.decode('utf-8')
    logging.debug("Sanitising XML events:\n %s", xml_doc)
    return _sanitise_and_store_events(xml_to_py.event_list_from_epcis_document_str(xml_doc))


def _sanitise_and_store_events(events):
    sanitised_events = sanitiser.sanitise_events(
        events=events, hashalg=HASH_ALGORITHM, dead_drop_url=DEAD_DROP_URL, config=CONFIG)
    db.insert_multiple(sanitised_events)
    return {"sanitised_events": sanitised_events}
