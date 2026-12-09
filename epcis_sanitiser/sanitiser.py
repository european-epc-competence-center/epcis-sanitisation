"""

.. module:: sanitiser
   :synopsis: This is the main module of the epcis sanitiser that derives sanitised events from epcis events.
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
import hashlib

from epcis_event_hash_generator import hash_generator
from epcis_sanitiser import DEFAULT_CONFIG


def _hash_alg_to_fct(hashalg='sha256'):
    """
    Convert the hashalg string that specifies the hashing algorithm to be used into
    the corresponding str -> str function that produces the named identifier
    """
    if hashalg == 'sha256':
        def hash_fct(x):
            return 'ni:///sha-256;' + \
                hashlib.sha256(x.encode('utf-8')).hexdigest()
    elif hashalg == 'sha3_256':
        def hash_fct(x):
            return 'ni:///sha3_256;' + \
                hashlib.sha3_256(x.encode('utf-8')).hexdigest()
    elif hashalg == 'sha384':
        def hash_fct(x):
            return 'ni:///sha-384;' + \
                hashlib.sha384(x.encode('utf-8')).hexdigest()
    elif hashalg == 'sha512':
        def hash_fct(x):
            return 'ni:///sha-512;' + \
                hashlib.sha512(x.encode('utf-8')).hexdigest()
    else:
        raise ValueError("Unsupported Hashing Algorithm: " + hashalg)

    return hash_fct


def sanitise_events(events, dead_drop_url, hashalg='sha256', config=DEFAULT_CONFIG):
    """
    Calculate the sanitized event for each event in the list and return the list of sanitized events.
    """

    logging.debug("Sanitising {}".format(events))

    hashes = hash_generator.epcis_hashes_from_events(events, hashalg)

    hash_fct = _hash_alg_to_fct(hashalg)

    if not dead_drop_url:
        dead_drop_url = config["dead_drop_url"]

    sanitised_events = []
    for event, hash in zip(events[2], hashes):
        sanitised_events.append(_sanitise_event(event, hash, hash_fct, dead_drop_url, config["sanitised_fields"]))

    return sanitised_events


def _normalise_hash_and_salt_if_necessary(value, hash_fct, hash_salt):
    if hash_salt is None:
        return value
    return hash_fct(value + hash_salt)


def _sanitise_event(event, hash, hash_fct, dead_drop_url, config):

    logging.debug("Sanitising event: %s", event)

    sanitised_event = {}

    sanitised_event["request_event_data_at"] = dead_drop_url

    for (field, hash_salt) in config.items():
        # special handling of event id (use event hash)
        if field == "eventId":
            sanitised_event[field] = _normalise_hash_and_salt_if_necessary(hash, hash_fct, hash_salt)
            continue
        # special handling of event type
        if field == "eventType":
            sanitised_event[field] = _normalise_hash_and_salt_if_necessary(event[0], hash_fct, hash_salt)
            continue

        # handling of all other keys
        for key, value, children in event[2]:
            if key == field:
                if not children:
                    sanitised_event[key] = _normalise_hash_and_salt_if_necessary(
                        value, hash_fct, hash_salt)
                else:
                    sanitised_event[key] = []
                    for child in children:
                        child_val, types = _value_and_types(child)
                        sanitised_value = _normalise_hash_and_salt_if_necessary(child_val, hash_fct, hash_salt)
                        # if the field has a type, add it as a query parameter
                        if types:
                            if len(types) > 1:
                                logging.warning("More than one type parameter for %s.", child_val)
                            sanitised_value += '?type=' + "&type=".join(types)
                        sanitised_event[key].append(sanitised_value)

    return sanitised_event


def _value_and_types(child):
    """
    Return the value and the list of type attributes of a list entry.
    The hash generator parses typed entries (e.g. bizTransaction, source, destination) into a tuple of
    sibling elements ((type, value, []), (name, value, [])) and untyped ones (e.g. epc) into (name, value, []).
    """
    if isinstance(child[0], tuple):
        types = [value for (name, value, _) in child if name == 'type']
        return next(value for (name, value, _) in child if name != 'type'), types
    return child[1], []
