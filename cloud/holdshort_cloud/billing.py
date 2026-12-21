"""Plans and Stripe subscriptions (Stripe's REST API directly; no SDK needed).

Without STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET, billing is off and every
org is treated as its current plan (handy for self-hosting and development).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.parse
import urllib.request

PLANS = {
    "free": {"name": "Free", "price": 0, "devices": 2, "history_days": 7,
             "blurb": "For trying Holdshort on a couple of computers.",
             "features": ["2 devices", "Approve from your phone", "Holdshort Guard: leak checks, tripwires, undo, kill switch",
                          "Industry policy templates", "7-day history"],
             "webhooks": False, "reports": False},
    "team": {"name": "Team", "price": 8, "devices": 100, "history_days": 90,
             "blurb": "For small businesses protecting every computer.",
             "features": ["Up to 100 devices", "Everything in Free", "Slack, Teams and Discord alerts",
                          "90-day history", "Team members and roles"],
             "webhooks": True, "reports": False},
    "business": {"name": "Business", "price": 15, "devices": 5000, "history_days": 365,
                 "blurb": "For companies with compliance, insurers or auditors to answer to.",
                 "features": ["Up to 5,000 devices and servers", "Everything in Team",
                              "Compliance reports for auditors and insurers", "1-year history",
                              "Priority support"],
                 "webhooks": True, "reports": True},
}


def plan(org: dict) -> dict:
    key = org.get("plan") or "free"
    if key != "free" and org.get("sub_status") not in (None, "active", "trialing", "early_access"):
        key = "free"  # lapsed subscription falls back to Free limits; nothing is deleted
    return PLANS.get(key, PLANS["free"]) | {"key": key}


def _stripe(settings, path: str, params: dict) -> dict:
    data = urllib.parse.urlencode(params, doseq=True).encode()
    req = urllib.request.Request(f"https://api.stripe.com/v1/{path}", data=data, method="POST",
                                 headers={"Authorization": f"Bearer {settings.stripe_secret}"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read())


def checkout_url(settings, org: dict, plan_key: str, devices: int, user_email: str) -> str:
    price = settings.stripe_prices.get(plan_key)
    if not price:
        raise ValueError("this plan has no Stripe price configured")
    params = {
        "mode": "subscription",
        "line_items[0][price]": price,
        "line_items[0][quantity]": max(1, devices),
        "line_items[0][adjustable_quantity][enabled]": "true",
        "line_items[0][adjustable_quantity][minimum]": 1,
        "client_reference_id": str(org["id"]),
        "metadata[org_id]": str(org["id"]),
        "metadata[plan]": plan_key,
        "subscription_data[metadata][org_id]": str(org["id"]),
        "subscription_data[metadata][plan]": plan_key,
        "success_url": f"{settings.public_url}/app/billing?done=1",
        "cancel_url": f"{settings.public_url}/app/billing",
        "allow_promotion_codes": "true",
    }
    if org.get("stripe_customer"):
        params["customer"] = org["stripe_customer"]
    else:
        params["customer_email"] = user_email
    return _stripe(settings, "checkout/sessions", params)["url"]


def portal_url(settings, org: dict) -> str:
    return _stripe(settings, "billing_portal/sessions",
                   {"customer": org["stripe_customer"], "return_url": f"{settings.public_url}/app/billing"})["url"]


def verify_webhook(secret: str, payload: bytes, header: str, tolerance: int = 300) -> dict:
    """Check Stripe's signature (HMAC-SHA256 over 't.payload') and timestamp. Raises ValueError if bad."""
    parts = dict(p.split("=", 1) for p in header.split(",") if "=" in p)
    t = parts.get("t")
    sigs = [v for k, v in (p.split("=", 1) for p in header.split(",") if "=" in p) if k == "v1"]
    if not t or not sigs:
        raise ValueError("missing signature")
    if abs(time.time() - int(t)) > tolerance:
        raise ValueError("signature too old")
    expected = hmac.new(secret.encode(), f"{t}.".encode() + payload, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, s) for s in sigs):
        raise ValueError("bad signature")
    return json.loads(payload)


def apply_event(db, event: dict) -> None:
    """Update an org's plan from a verified Stripe event."""
    obj = event.get("data", {}).get("object", {})
    kind = event.get("type", "")
    org_id = (obj.get("metadata") or {}).get("org_id") or obj.get("client_reference_id")
    if not org_id:
        return
    if kind == "checkout.session.completed":
        db.run("UPDATE orgs SET plan=?, stripe_customer=?, stripe_sub=?, sub_status='active' WHERE id=?",
               (obj.get("metadata") or {}).get("plan", "team"), obj.get("customer"), obj.get("subscription"), int(org_id))
    elif kind in ("customer.subscription.updated", "customer.subscription.created"):
        db.run("UPDATE orgs SET sub_status=?, stripe_sub=?, plan=COALESCE(?, plan) WHERE id=?",
               obj.get("status"), obj.get("id"), (obj.get("metadata") or {}).get("plan"), int(org_id))
    elif kind == "customer.subscription.deleted":
        db.run("UPDATE orgs SET sub_status='canceled', plan='free' WHERE id=?", int(org_id))
