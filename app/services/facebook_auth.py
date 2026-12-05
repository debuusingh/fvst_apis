"""
Verifies the Facebook access token your frontend gets from the
Facebook Login SDK. We just ask Facebook's Graph API "who does this
token belong to" — if the token is fake/expired, Facebook rejects it.
"""

import requests
from fastapi import HTTPException


def verify_facebook_token(access_token: str) -> dict:
    resp = requests.get(
        "https://graph.facebook.com/me",
        params={"fields": "id,name,email,picture", "access_token": access_token},
        timeout=10,
    )
    if resp.status_code != 200:
        raise HTTPException(status_code=401, detail="Invalid Facebook token")

    data = resp.json()
    return {
        "provider_user_id": data["id"],
        "email": data.get("email"),  # Facebook sometimes withholds this if user denied the permission
        "name": data.get("name"),
        "avatar_url": data.get("picture", {}).get("data", {}).get("url"),
    }
