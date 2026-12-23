"""Validate externally issued OAuth access tokens; no homegrown issuer."""
import asyncio
import jwt
from mcp.server.auth.provider import AccessToken
from .config import Auth


class Verifier:
    def __init__(self, config: Auth):
        self.config = config
        # Edge filters (e.g. Cloudflare error 1010) block urllib's default User-Agent.
        self.keys = jwt.PyJWKClient(config.jwks_url, timeout=5,
                                    headers={"User-Agent": "coldaisle-connect"})

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            key = await asyncio.to_thread(self.keys.get_signing_key_from_jwt, token)
            claims = jwt.decode(token, key.key, algorithms=["RS256"], issuer=self.config.issuer,
                                audience=self.config.audience,
                                options={"require": ["exp", "iss", "aud", "sub"]})
            if claims["sub"] not in self.config.subjects:
                return None
            scope = claims.get("scope", "")
            if not isinstance(scope, str):
                return None
            return AccessToken(token=token, client_id=str(claims.get("client_id", claims.get("azp", ""))),
                               subject=claims["sub"], scopes=scope.split(), expires_at=int(claims["exp"]))
        except Exception:
            # Do not disclose JWTs, claims, issuer internals, or exception payloads.
            return None
