"""Offline country-code -> continent grouping for exit-IP metadata.

The tester and local agent only need the two-letter country code that
Cloudflare's /cdn-cgi/trace reports (``loc=DE``). This module turns it into a
stable continent key used for panel grouping and regional exports; no network
call or external database is required.
"""
from __future__ import annotations

import re

REGION_LABELS_FA = {
    "asia": "آسیا",
    "europe": "اروپا",
    "north-america": "آمریکای شمالی",
    "south-america": "آمریکای جنوبی",
    "africa": "آفریقا",
    "oceania": "اقیانوسیه",
    "antarctica": "جنوبگان",
    "unknown": "نامشخص",
}

_BY_REGION = {
    "europe": """
        AD AL AT AX BA BE BG BY CH CZ DE DK EE ES FI FO FR GB GG GI GR HR HU
        IE IM IS IT JE LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS RU SE SI
        SJ SK SM UA VA XK
    """,
    "asia": """
        AE AF AM AZ BD BH BN BT CN CY GE HK ID IL IN IQ IR JO JP KG KH KP KR
        KW KZ LA LB LK MM MN MO MV MY NP OM PH PK PS QA SA SG SY TH TJ TL TM
        TR TW UZ VN YE
    """,
    "north-america": """
        AG AI AW BB BL BM BQ BS BZ CA CR CU CW DM DO GD GL GP GT HN HT JM KN
        KY LC MF MQ MS MX NI PA PM PR SV SX TC TT US VC VG VI
    """,
    "south-america": """
        AR BO BR CL CO EC FK GF GY PE PY SR UY VE
    """,
    "africa": """
        AO BF BI BJ BW CD CF CG CI CM CV DJ DZ EG EH ER ET GA GH GM GN GQ GW
        KE KM LR LS LY MA MG ML MR MU MW MZ NA NE NG RE RW SC SD SH SL SN SO
        SS ST SZ TD TG TN TZ UG YT ZA ZM ZW
    """,
    "oceania": """
        AS AU CC CK CX FJ FM GU KI MH MP NC NF NR NU NZ PF PG PN PW SB TK TO
        TV UM VU WF WS
    """,
    "antarctica": "AQ",
}

COUNTRY_REGION: dict[str, str] = {}
for _region, _codes in _BY_REGION.items():
    for _code in _codes.split():
        COUNTRY_REGION[_code] = _region

_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_KNOWN_REGIONS = frozenset(REGION_LABELS_FA)


def normalize_country(value) -> str:
    code = str(value or "").strip().upper()
    if _COUNTRY_RE.match(code):
        return code
    return ""


def region_for(country) -> str:
    """Continent key for an ISO-3166 alpha-2 country code (or 'unknown')."""
    code = normalize_country(country)
    return COUNTRY_REGION.get(code, "unknown")


def normalize_region(value) -> str:
    key = str(value or "").strip().lower()
    return key if key in _KNOWN_REGIONS else "unknown"


def region_label_fa(region: str) -> str:
    return REGION_LABELS_FA.get(normalize_region(region), REGION_LABELS_FA["unknown"])
