"""Pull links, phone numbers, IBANs and the sender out of a pasted message. Pure functions, no network."""
import re
import unicodedata

import phonenumbers
from phonenumbers import PhoneNumberType

URL_RE = re.compile(r"""(?ix)
    \b(?:https?://|hxxps?://|www\.)[^\s<>"'()\[\]{}]+
  | \b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,30})(?::\d{2,5})?/[^\s<>"'()\[\]{}]*
  | \b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|top|xyz|click|link|shop|online|site|live|icu|
       cyou|buzz|sbs|cfd|vip|life|app|io|co|me|gr|uk|de|fr|es|it|eu|us|ly|to|gl|gd|at|cc|ws|rest|bond|monster|support|help)\b
""")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?)\b")
SENDER_RE = re.compile(r"(?im)^\s*(?:from|de|von|από|apo|expéditeur|remitente|absender|sender)\s*:\s*(.+)$")

# official IBAN lengths (ISO 13616 registry, common countries)
IBAN_LEN = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22, "BR": 29, "BY": 28,
    "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18,
    "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22,
    "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21, "LT": 20,
    "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18,
    "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "SA": 24, "SC": 31, "SE": 24,
    "SI": 19, "SK": 24, "SM": 27, "ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24,
    "XK": 20, "LT_": 20,
}


def fold(text):
    """lowercase, strip accents (Greek tonos too), final sigma -> sigma: for keyword matching in any language."""
    t = unicodedata.normalize("NFD", text.lower())
    t = "".join(c for c in t if unicodedata.category(c) != "Mn")
    return t.replace("ς", "σ")


def links(text):
    out = []
    t = text.replace("hxxp", "http").replace("[.]", ".").replace("(.)", ".")
    t = EMAIL_RE.sub(" ", t)
    for m in URL_RE.finditer(t):
        u = m.group(0).rstrip(".,;:!?)»”'\"")
        if EMAIL_RE.fullmatch(u) or "@" in u.split("/")[0]:
            continue
        if re.fullmatch(r"[\d.]+", u):
            continue
        if not u.lower().startswith(("http://", "https://")):
            u = "https://" + u
        if u not in out:
            out.append(u)
    return out[:10]


def iban_valid(raw):
    s = re.sub(r"\s+", "", raw).upper()
    cc = s[:2]
    if cc not in IBAN_LEN or len(s) != IBAN_LEN[cc] or not s[2:4].isdigit():
        return False
    num = "".join(str(int(ch, 36)) for ch in s[4:] + s[:4])
    return int(num) % 97 == 1


def ibans(text):
    out = []
    for m in IBAN_RE.finditer(text.upper()):
        raw = re.sub(r"\s+", "", m.group(1))
        # the regex is greedy across spaces; trim to the country's length before validating
        cc = raw[:2]
        if cc in IBAN_LEN:
            raw = raw[:IBAN_LEN[cc]]
        out.append({"iban": raw[:4] + "…" + raw[-4:], "country": cc, "valid": iban_valid(raw)})
    return out[:5]


_PTYPE = {PhoneNumberType.MOBILE: "mobile", PhoneNumberType.FIXED_LINE: "landline",
          PhoneNumberType.FIXED_LINE_OR_MOBILE: "landline or mobile", PhoneNumberType.TOLL_FREE: "toll-free",
          PhoneNumberType.PREMIUM_RATE: "premium-rate", PhoneNumberType.SHARED_COST: "shared-cost",
          PhoneNumberType.VOIP: "internet (VoIP)", PhoneNumberType.PERSONAL_NUMBER: "personal number",
          PhoneNumberType.UAN: "company number", PhoneNumberType.PAGER: "pager"}


def phones(text, region="GR"):
    out, seen = [], set()
    for reg in dict.fromkeys([region or "GR", "US", "GB"]):
        for m in phonenumbers.PhoneNumberMatcher(text, reg, leniency=phonenumbers.Leniency.POSSIBLE):
            n = m.number
            e164 = phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.E164)
            if e164 in seen:
                continue
            seen.add(e164)
            valid = phonenumbers.is_valid_number(n)
            out.append({"number": phonenumbers.format_number(n, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                        "country": phonenumbers.region_code_for_number(n) or "??", "valid": valid,
                        "type": _PTYPE.get(phonenumbers.number_type(n), "unknown") if valid else "invalid",
                        "explicit_country_code": m.raw_string.strip().startswith(("+", "00"))})
        if out:
            break
    return out[:8]


def sender(text):
    m = SENDER_RE.search(text)
    if m:
        return m.group(1).strip()[:120]
    em = EMAIL_RE.search(text[:400])
    return em.group(0) if em else None


def extract(text, region=None):
    return {"links": links(text), "phones": phones(text, region), "ibans": ibans(text), "sender": sender(text),
            "emails": list(dict.fromkeys(EMAIL_RE.findall(text)))[:5]}
