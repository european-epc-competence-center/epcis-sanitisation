from pathlib import Path

from epcis_sanitiser.__main__ import main

EVENTS = Path(__file__).parent / "events"


def test_main(capsys):
    main([str(EVENTS / "ReferenceEventHashAlgorithm.xml")])
    assert "ni:///sha-256;" in capsys.readouterr().out
