"""Explicit public authority admission before authentication or proxy headers."""
import re
from starlette.responses import PlainTextResponse


def public_host(value):
    if value is None:
        return None
    if (not isinstance(value,str) or not 1 <= len(value) <= 253 or value != value.lower()
        or "." not in value or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label)
                                   for label in value.split("."))
        or re.fullmatch(r"[0-9.]+",value)):
        raise ValueError("APPSEC_PUBLIC_HOST must be one canonical ASCII DNS hostname")
    return value


def loopback(host):
    match=re.fullmatch(r"(localhost|127\.0\.0\.1|\[::1\])(?::([0-9]{1,5}))?",host)
    return bool(match and (match[2] is None or 1 <= int(match[2]) <= 65535))


class Ingress:
    def __init__(self, app, hostname, fallback=None):
        self.app=app
        if fallback is not None and hostname is None:
            raise ValueError("A fallback requires a primary public hostname")
        self.hosts = {public_host(name) for name in (hostname, fallback) if name is not None}

    async def __call__(self, scope, receive, send):
        if scope["type"]!="http":
            return await self.app(scope,receive,send)

        async def protected(message):
            if message["type"]=="http.response.start":
                headers=[(k,v) for k,v in message.get("headers",[]) if k.lower() not in
                         (b"cache-control",b"x-content-type-options")]
                message=dict(message,headers=headers+[(b"cache-control",b"private, no-store"),
                                                     (b"x-content-type-options",b"nosniff")])
            await send(message)

        values=[v for k,v in scope["headers"] if k.lower()==b"host"]
        host=values[0].decode("latin1") if len(values)==1 else ""
        if not (loopback(host) or host in self.hosts):
            return await PlainTextResponse("Invalid host",400)(scope,receive,protected)
        if host in self.hosts:
            # The admitted raw authority is the only input for the browser-facing
            # scheme. The tunnel may forward HTTPS traffic to a loopback HTTP origin.
            scope.setdefault("state", {})["public_origin"] = "https://" + host
        if host in self.hosts and scope["method"] not in {"GET", "HEAD", "OPTIONS"}:
            origins=[v for k,v in scope["headers"] if k.lower()==b"origin"]
            fetch=[v for k,v in scope["headers"] if k.lower()==b"sec-fetch-site"]
            allowed=(origins==[("https://"+host).encode()] and fetch in ([],[b"same-origin"],[b"none"]))
            if not allowed and not (not origins and not fetch):
                return await PlainTextResponse("Invalid public origin",403)(scope,receive,protected)
        await self.app(scope,receive,protected)
