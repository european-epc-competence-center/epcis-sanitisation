"""

.. module:: dead_drop
   :synopsis: Webservice to facilitate requests for resources to an unknown / anonymous
              party.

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
from datetime import datetime, timedelta

from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse
from pydantic import BaseModel
from tinydb import Query, TinyDB

DEFAULT_LIFETIME_IN_DAYS = 30
DATE_FORMAT = '%Y-%m-%d %H:%M:%S'

# Served standalone (uvicorn dead_drop.dead_drop:app) or mounted under /dead_drop by epcis_sanitiser.webservice.
# Endpoints are async on purpose: they run one at a time on the event loop, since TinyDB is not thread safe.
app = FastAPI(title="EPCIS Sanitisation Dead Drop",
              description="Public notes board to request resources from an unknown / anonymous party.")
db = TinyDB(os.path.join(os.environ.get("DATA_DIR", "."), "dead_drop_db.json"))


class Adress(BaseModel):
    endpoint: str
    protocol: str | None = None

    def asdict(self):
        re = {"endpoint": self.endpoint}
        if self.protocol:
            re["protocol"] = self.protocol
        return re


class Authorisation(BaseModel):
    id: str
    credentials: dict | None = None

    def asdict(self):
        re = {"id": self.id}
        if self.credentials:
            re["credentials"] = self.credentials
        return re


class Request(BaseModel):
    requesting: str
    recipient: Adress
    auth: Authorisation | None = None
    valid_until: datetime | None = None

    def asdict(self):
        re = {"requesting": self.requesting,
              "recipient": self.recipient.asdict()
              }
        if self.auth:
            re["auth"] = self.auth.asdict()
        if self.valid_until:
            re["valid_until"] = self.valid_until.strftime(DATE_FORMAT)

        return re


@app.get("/", include_in_schema=False)
async def redirect_to_docs():
    return RedirectResponse("docs")


@app.put("/request/")
async def store_request(request: Request) -> str:
    if not request.valid_until:
        request.valid_until = datetime.now() + timedelta(days=DEFAULT_LIFETIME_IN_DAYS)
    db.insert(request.asdict())
    return "Request stored"


@app.get("/request/{requesting}")
async def find_request(requesting: str) -> list[Request]:
    _remove_old_requests()
    logging.debug("looking for '%s'", requesting)
    matches = db.search(Query().requesting == requesting)
    logging.debug("found %s", matches)
    if matches:
        return matches

    raise HTTPException(
        status_code=404, detail="No requests requesting '{}' found".format(requesting))


@app.get("/request")
async def find_all_requests() -> list[Request]:
    """Return all requests. Caution: A production implementation might not want
    to offer this functionality as it potentially exposes all requesting parties.
    """
    _remove_old_requests()
    return db.all()


def _remove_old_requests():
    removed = db.remove(Query().valid_until.test(
        lambda valid: datetime.strptime(valid, DATE_FORMAT) < datetime.now()))
    logging.debug("removed old requests: %s", removed)
