"""Offline country/region mapping and trace parsing tests."""
from proxgate import geo
from proxgate.tester import parse_trace


def test_country_region_mapping_covers_major_continents():
    assert geo.COUNTRY_REGION["DE"] == "europe"
    assert geo.COUNTRY_REGION["US"] == "north-america"
    assert geo.COUNTRY_REGION["BR"] == "south-america"
    assert geo.COUNTRY_REGION["IR"] == "asia"
    assert geo.COUNTRY_REGION["JP"] == "asia"
    assert geo.COUNTRY_REGION["EG"] == "africa"
    assert geo.COUNTRY_REGION["AU"] == "oceania"
    assert len(geo.COUNTRY_REGION) > 200


def test_region_normalization_and_unknown():
    assert geo.region_for("de") == "europe"
    assert geo.region_for("") == "unknown"
    assert geo.region_for("XX") == "unknown"
    assert geo.normalize_country(" de ") == "DE"
    assert geo.normalize_country("DEU") == ""
    assert geo.normalize_region("Europe") == "europe"
    assert geo.region_label_fa("europe") == "اروپا"
    assert geo.region_label_fa("bogus") == "نامشخص"


def test_parse_trace_extracts_country_and_colo():
    body = b"fl=1\nh=speed.cloudflare.com\nip=1.2.3.4\nloc=de\ncolo=fra\n"
    assert parse_trace(body) == ("DE", "FRA")
    assert parse_trace(b"nothing") == ("", "")
