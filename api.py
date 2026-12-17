"""Scam Radar API + page. Stores only anonymous daily totals (country, type, brand) — never the message."""
from datetime import date, timedelta

from fastapi import APIRouter, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from sqlalchemy import func

from core.models import ScamStat
from engines.scamradar.analyze import analyze
from products.shield.common import RateLimit, page
from web.deps import get_session

router = APIRouter()
limit = RateLimit(per_minute=10)


class ScamIn(BaseModel):
    text: str = Field(max_length=20000)
    country: str | None = Field(default=None, max_length=2)
    check_links: bool = True


def record(s, stat, day=None):
    day = day or date.today()
    row = s.query(ScamStat).filter_by(day=day, country=stat["country"], scam_type=stat["type"], brand=stat["brand"]).first()
    if row:
        row.count += 1
    else:
        s.add(ScamStat(day=day, country=stat["country"], scam_type=stat["type"], brand=stat["brand"], count=1))
    s.commit()


@router.post("/api/scam")
async def api_scam(body: ScamIn, s=Depends(get_session), _=Depends(limit)):
    try:
        r = await run_in_threadpool(analyze, body.text, body.country, body.check_links)
    except ValueError as e:
        raise HTTPException(400, str(e)) from None
    stat = r.pop("_stat")
    if r["verdict"] != "No obvious scam signs":
        record(s, stat)
    return r


@router.get("/api/scam/waves")
def api_waves(days: int = 30, s=Depends(get_session)):
    since = date.today() - timedelta(days=max(1, min(days, 365)))
    q = s.query(ScamStat.country, ScamStat.scam_type, ScamStat.brand, func.sum(ScamStat.count).label("n")) \
        .filter(ScamStat.day >= since).group_by(ScamStat.country, ScamStat.scam_type, ScamStat.brand) \
        .order_by(func.sum(ScamStat.count).desc()).limit(50).all()
    return {"since": since.isoformat(), "rows": [{"country": c, "type": t, "brand": b or None, "count": int(n)} for c, t, b, n in q]}


@router.get("/tools/scam-radar")
def scam_page():
    return page("scamradar.html")
