"""Scam Radar: one pasted message in, a verdict with reasons out. Nothing here stores the text."""
from concurrent.futures import ThreadPoolExecutor

from core import netsafe
from engines.linkcheck import data as lcdata
from engines.linkcheck.checks import check as link_check
from engines.linkcheck.checks import split_host
from engines.scamradar import classify
from engines.scamradar.extract import extract

LIKELY, CAREFUL = 60, 30
BRAND_DOMAINS = {display: doms for _, (display, doms) in lcdata.BRANDS.items()}


def _official_for(brand):
    if not brand:
        return None
    for display, doms in BRAND_DOMAINS.items():
        if display == brand or display.split(" (")[0] == brand.split(" (")[0]:
            return doms
    return None


def _check_link(u, ctx):
    try:
        r = link_check(u, ctx) if ctx is not None else link_check(u)
        return {"url": u, "final_url": r["final_url"], "score": r["score"], "verdict": r["verdict"],
                "domain": r["domain"]["name"], "top_reasons": [x["text"] for x in r["reasons"] if x["kind"] == "bad"][:3]}
    except netsafe.BlockedURL:
        return {"url": u, "final_url": u, "score": 0, "verdict": "Dangerous", "domain": None,
                "top_reasons": ["Points to a private/internal address"]}
    except Exception as e:  # noqa: BLE001
        return {"url": u, "final_url": u, "score": None, "verdict": "Unknown", "domain": None,
                "top_reasons": [f"Could not check ({type(e).__name__})"]}


def analyze(text, country=None, check_links=True, link_ctx=None, ai_transport=None):
    text = (text or "").strip()
    if not text:
        raise ValueError("Paste a message first.")
    if len(text) > 20000:
        raise ValueError("That's too long. Paste just the message (under 20,000 characters).")
    ex = extract(text, region=(country or "GR").upper())
    sig = classify.signals(text)
    rb = classify.rules(text)
    ai = classify.ai(text, ai_transport)
    typ = ai["type"] if ai else rb["type"]
    brand = (ai or {}).get("brand") or sig["brand"]
    short = brand.split(" (")[0] if brand else None
    reasons, score = [], 0

    if ai:
        score += round(70 * ai["scam_probability"])
        reasons += [{"kind": "bad" if ai["scam_probability"] >= 0.5 else "info", "text": r} for r in ai["reasons"]]
    elif typ != "none":
        score += 35
        reasons.append({"kind": "bad", "text": f"Reads like a typical {classify.LABELS[typ].lower()} message"})

    if sig["urgency"]:
        score += 10
        reasons.append({"kind": "bad", "text": "Pushes you to act fast", "detail": ", ".join(sig["urgency"])})
    if sig["sensitive"]:
        score += 15
        reasons.append({"kind": "bad", "text": "Asks for a password, code or card details",
                        "detail": "Real companies never ask for these by message"})

    links = []
    if ex["links"]:
        if check_links:
            with ThreadPoolExecutor(min(5, len(ex["links"]))) as pool:
                links = list(pool.map(lambda u: _check_link(u, link_ctx), ex["links"][:5]))
        else:
            links = [{"url": u, "final_url": u, "score": None, "verdict": "Not checked", "domain": split_host(u)["registrable"],
                      "top_reasons": []} for u in ex["links"][:5]]
        worst = min((l["score"] for l in links if l["score"] is not None), default=None)
        if any(l["verdict"] == "Dangerous" for l in links):
            score += 30
            reasons.append({"kind": "bad", "text": "Contains a dangerous link",
                            "detail": next(l["domain"] or l["url"] for l in links if l["verdict"] == "Dangerous")})
        elif any(l["verdict"] == "Suspicious" for l in links):
            score += 15
            reasons.append({"kind": "bad", "text": "Contains a suspicious link"})
        if any(split_host(l["url"])["registrable"] in lcdata.SHORTENERS for l in links):
            score += 5
            reasons.append({"kind": "bad", "text": "Uses a short link that hides where it goes"})
        official = _official_for(brand)
        if official:
            off_doms = {l.get("domain") or split_host(l["final_url"])["registrable"] for l in links}
            bad = [d for d in off_doms if d and d not in official and d not in lcdata.SHORTENERS]
            if bad:
                score += 25
                reasons.append({"kind": "bad", "text": f"Says it's from {short} but the link isn't {short}'s website",
                                "detail": f"Link goes to {bad[0]}; {short} uses {official[0]}"})
            elif off_doms and all(d in official for d in off_doms if d):
                score -= 25
                reasons.append({"kind": "good", "text": f"Links go to {short}'s real website", "detail": ", ".join(sorted(d for d in off_doms if d))})
        if sig["payment"] and typ in ("parcel", "government", "bank"):
            score += 10
            reasons.append({"kind": "bad", "text": "Asks for a small payment through a link",
                            "detail": "Fake delivery fees, tolls and fines are the most common scam texts"})
        if worst is not None and worst >= 70 and not any(r["kind"] == "bad" and "link" in r["text"] for r in reasons):
            reasons.append({"kind": "good", "text": "The links go to well-established sites"})

    for p in ex["phones"]:
        if p["type"] == "premium-rate":
            score += 15
            reasons.append({"kind": "bad", "text": "Premium-rate phone number", "detail": f"{p['number']} costs a lot per minute"})
        elif not p["valid"] and p["explicit_country_code"]:
            score += 5
            reasons.append({"kind": "bad", "text": "Phone number isn't valid", "detail": p["number"]})
    for i in ex["ibans"]:
        if not i["valid"]:
            score += 5
            reasons.append({"kind": "bad", "text": "Bank account number (IBAN) fails its checksum", "detail": i["iban"]})
        elif typ in ("romance", "investment", "job", "prize") or (country and i["country"] != country.upper()):
            score += 10
            reasons.append({"kind": "bad", "text": f"Asks you to send money to an account in {i['country']}",
                            "detail": f"{i['iban']} (valid number, but check who really owns it)"})
    if ex["sender"] and brand and (official := _official_for(brand)):
        sd = ex["sender"].rsplit("@", 1)[-1].strip(" >").lower() if "@" in ex["sender"] else None
        if sd and split_host("https://" + sd)["registrable"] not in official:
            score += 15
            reasons.append({"kind": "bad", "text": f"Sender address isn't {short}'s", "detail": sd})

    score = max(0, min(100, score))
    verdict = "Likely scam" if score >= LIKELY else "Be careful" if score >= CAREFUL else "No obvious scam signs"
    if verdict != "Likely scam" and typ == "none":
        typ_out = "none"
    else:
        typ_out = typ if typ != "none" else "other"
    stat_country = (country or next((p["country"] for p in ex["phones"] if p["explicit_country_code"]), None) or "??")
    return {
        "score": score, "verdict": verdict, "type": typ_out, "type_label": classify.LABELS[typ_out], "brand": brand,
        "reasons": reasons, "links": links, "phones": ex["phones"], "ibans": ex["ibans"],
        "sender": ex["sender"], "classifier": "ai" if ai else "rules",
        "advice": _advice(typ_out, verdict),
        "_stat": {"country": stat_country.upper()[:2], "type": typ_out, "brand": (brand or "")[:60]},
    }


def _advice(typ, verdict):
    if verdict == "No obvious scam signs":
        return ["If you're unsure, contact the sender using a number or website you already know, not one in the message."]
    base = ["Don't click the links or reply.", "Don't share codes, passwords or card numbers with anyone.",
            "Contact the company through its official app or a number you already know."]
    extra = {"parcel": "Couriers don't ask for small fees by text. Check the tracking number on the courier's own site.",
             "bank": "Your bank will never ask you to 'verify' by link. Call the number on the back of your card.",
             "government": "Tax offices and toll operators don't send payment links by SMS. Log in to the official site yourself.",
             "prize": "You can't win a contest you didn't enter. Real prizes never cost a fee.",
             "investment": "Guaranteed high returns don't exist. Check the firm on your financial regulator's register.",
             "romance": "Never send money to someone you've only met online, whatever the story.",
             "job": "Real employers don't pay you to like videos or ask you to pay to start."}.get(typ)
    return base + ([extra] if extra else []) + ["If you already paid or shared details, call your bank now and report it to the police."]
