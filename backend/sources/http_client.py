import asyncio
import codecs
import zlib
from dataclasses import dataclass

import httpx
from .. import fixtures
from ..graph_store import cache_get, cache_set

UA = "bounce-cti/0.1 (+research)"

# Paramètres de requête qui portent un secret : ils ne doivent jamais entrer dans une clé de cache
# (la table `cache` est copiée avec la base ; une clé qui tourne invaliderait aussi tout le cache).
# `signature`, `sig`, `pass` en sont absents exprès : ce sont aussi des paramètres métier (MalwareBazaar
# `get_siginfo` passe `signature=<famille>`), les retirer ferait collisionner des requêtes différentes.
_SECRET_PARAMS = frozenset({
    "key", "apikey", "api_key", "api-key", "x-api-key", "token", "api_token", "apitoken",
    "access_token", "auth", "secret", "client_secret", "password",
})


def cache_params(params):
    """`params` sans les paramètres d'authentification, pour fabriquer une clé de cache.
    Accepte un dict ou une liste de tuples (httpx accepte les deux)."""
    if not params:
        return params
    if isinstance(params, dict):
        return {k: v for k, v in params.items() if str(k).lower() not in _SECRET_PARAMS}
    try:
        return [(k, v) for k, v in params if str(k).lower() not in _SECRET_PARAMS]
    except (TypeError, ValueError):
        return params


def _replay_miss(key: str) -> None:
    """In fixture replay a cache miss is a question the captured run never
    asked. Fail it here, under its own name, the way a dead network fails —
    before any request, so the offline guard is the second wall, not the first."""
    if fixtures.replaying():
        raise httpx.ConnectError(
            f"{fixtures.REPLAY_MISS}: no recorded response for {fixtures.redact(key)}")


# ── Bounded read, for pages a third party controls ─────────────────────────
MAX_PAGE_BYTES = 2_000_000    # decoded bytes kept of one page
PAGE_DEADLINE_S = 30.0        # whole exchange: connection, redirects, body
MAX_REDIRECTS = 5
TEXT_CHARS = 8000             # characters get_text returns...
TEXT_READ_BYTES = 64_000      # ...and enough bytes for them in any charset
_GZIP_NAMES = ("gzip", "x-gzip")


@dataclass
class Page:
    """A response read under a limit. `truncated`: the body went past it."""
    status: int
    url: str
    headers: httpx.Headers
    content: bytes
    truncated: bool

    @property
    def text(self) -> str:
        """The body decoded with the charset of the headers, else UTF-8.

        Only real text encodings: Python also registers byte transforms and
        name encodings as codecs, and a page must not pick one of those."""
        name = "utf-8"
        for part in self.headers.get("content-type", "").split(";")[1:]:
            key, _, value = part.partition("=")
            if key.strip().lower() == "charset":
                try:
                    codec = codecs.lookup(value.strip().strip("\"'"))
                except (LookupError, ValueError):
                    break
                if codec._is_text_encoding and codec.name not in ("idna", "punycode"):
                    name = codec.name
                break
        try:
            return self.content.decode(name, errors="replace")
        except (UnicodeError, LookupError):
            return self.content.decode("utf-8", errors="replace")


async def _read_body(r: httpx.Response, limit: int) -> tuple[bytes, bool]:
    """(body, truncated), at most `limit` bytes once decoded. The decompressor
    is told the limit, so a small compressed body never expands past it."""
    codings = [c.strip().lower() for c in r.headers.get("content-encoding", "").split(",")]
    codings = [c for c in codings if c and c != "identity"]
    if len(codings) > 1 or any(c not in (*_GZIP_NAMES, "deflate") for c in codings):
        # Not one of the encodings the request accepts.
        raise httpx.DecodingError(f"unsupported content-encoding: {', '.join(codings)[:80]}")
    inflate = None
    if codings:
        inflate = zlib.decompressobj(zlib.MAX_WBITS | (16 if codings[0] in _GZIP_NAMES else 0))
    out = bytearray()
    received = 0
    async for chunk in r.aiter_raw():
        received += len(chunk)
        if inflate is None:
            out += chunk[:limit + 1 - len(out)]
        else:
            room = limit + 1 - len(out)
            try:
                out += inflate.decompress(chunk, room)
            except zlib.error as e:
                if codings[0] != "deflate" or received != len(chunk):
                    raise httpx.DecodingError(str(e)) from e
                # "deflate" is sent raw by some servers.
                inflate = zlib.decompressobj(-zlib.MAX_WBITS)
                try:
                    out += inflate.decompress(chunk, room)
                except zlib.error as e2:
                    raise httpx.DecodingError(str(e2)) from e2
        if len(out) > limit or received > limit:
            return bytes(out[:limit]), True
        if inflate is not None and inflate.eof:
            # A second gzip member is not read: say so.
            return bytes(out), bool(inflate.unused_data)
    return bytes(out), False


async def fetch_page(client: httpx.AsyncClient, url: str, *, headers: dict | None = None,
                     params: dict | None = None, max_bytes: int = MAX_PAGE_BYTES,
                     deadline: float = PAGE_DEADLINE_S, follow_redirects: bool = True) -> Page:
    """GET `url`, reading the body as a stream under two limits: `max_bytes`
    once decoded, and `deadline` seconds for the whole exchange (the client's
    own timeout only bounds each read). Past the first the body is cut and
    `truncated` is set; past the second, httpx.ReadTimeout.

    Redirects are followed here: httpx would read the whole body of each one."""
    async def run() -> Page:
        request = client.build_request("GET", url, params=params,
                                       headers={**(headers or {}), "Accept-Encoding": "gzip, deflate"})
        for _ in range(MAX_REDIRECTS + 1):
            r = await client.send(request, stream=True, follow_redirects=False)
            try:
                if follow_redirects and r.next_request is not None:
                    request = r.next_request
                    continue
                body, truncated = await _read_body(r, max_bytes)
                return Page(r.status_code, str(r.url), r.headers, body, truncated)
            finally:
                await r.aclose()
        raise httpx.TooManyRedirects(f"more than {MAX_REDIRECTS} redirects", request=request)

    try:
        return await asyncio.wait_for(run(), deadline)
    except asyncio.TimeoutError:
        raise httpx.ReadTimeout(f"no complete answer in {deadline:g} s") from None


async def get_json(url: str, headers: dict | None = None, params: dict | None = None,
                   ttl: float = 86400, cache_key: str | None = None) -> dict:
    key = cache_key or f"GET|{url}|{cache_params(params)}"
    cached = cache_get(key, ttl=ttl)
    if cached is not None:
        return cached
    _replay_miss(key)
    h = {"User-Agent": UA}
    if headers:
        h.update(headers)
    async with httpx.AsyncClient(timeout=30, follow_redirects=True) as c:
        r = await c.get(url, headers=h, params=params)
        try:
            data = r.json()
        except Exception:
            data = {"_status": r.status_code, "_text": r.text[:2000]}
    cache_set(key, data)
    return data


async def post_json(url: str, headers: dict | None = None, json_body: dict | None = None,
                    ttl: float = 86400, cache_key: str | None = None) -> dict:
    key = cache_key or f"POST|{url}|{cache_params(json_body)}"
    cached = cache_get(key, ttl=ttl)
    if cached is not None:
        return cached
    _replay_miss(key)
    h = {"User-Agent": UA, "Content-Type": "application/json"}
    if headers:
        h.update(headers)
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(url, headers=h, json=json_body)
        try:
            data = r.json()
        except Exception:
            data = {"_status": r.status_code, "_text": r.text[:2000]}
    cache_set(key, data)
    return data


async def get_text(url: str, headers: dict | None = None, params: dict | None = None,
                   ttl: float = 86400, cache_key: str | None = None,
                   follow_redirects: bool = True) -> dict:
    """GET returning the raw response shape {status, final_url, text} rather than
    parsed JSON — needed by sources that probe HTML pages (e.g. username
    enumeration). Transient failures (status 0) are NOT cached so a network
    blip doesn't poison the cache for the full TTL."""
    key = cache_key or f"TXT|{url}|{cache_params(params)}"
    cached = cache_get(key, ttl=ttl)
    if cached is not None:
        return cached
    h = {"User-Agent": UA}
    if headers:
        h.update(headers)
    try:
        _replay_miss(key)
        async with httpx.AsyncClient(timeout=15) as c:
            r = await fetch_page(c, url, headers=h, params=params, max_bytes=TEXT_READ_BYTES,
                                 follow_redirects=follow_redirects)
            data = {"status": r.status, "final_url": r.url, "text": r.text[:TEXT_CHARS]}
    except Exception as e:  # network error / timeout — surface, don't cache
        return {"status": 0, "final_url": url, "text": "", "error": str(e)[:200]}
    cache_set(key, data)
    return data


async def post_form(url: str, headers: dict | None = None, form_data: dict | None = None,
                    ttl: float = 86400, cache_key: str | None = None) -> dict:
    """POST with application/x-www-form-urlencoded body (needed by MalwareBazaar, URLhaus)."""
    key = cache_key or f"FORM|{url}|{cache_params(form_data)}"
    cached = cache_get(key, ttl=ttl)
    if cached is not None:
        return cached
    _replay_miss(key)
    h = {"User-Agent": UA}
    if headers:
        h.update(headers)
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(url, headers=h, data=form_data)
        try:
            data = r.json()
        except Exception:
            data = {"_status": r.status_code, "_text": r.text[:2000]}
    cache_set(key, data)
    return data
