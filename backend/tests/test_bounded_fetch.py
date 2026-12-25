"""Pages of third parties are read as a stream, bounded in decoded bytes and in
total time, by the three tools that open them. Local transport, no network."""
import asyncio
import gzip
import time
import zlib

import httpx
import pytest

from backend.sources import fingerprints, http_client, takeover, website_enrich

CHUNK = b"a" * 50_000
SERVED_MAX = 400  # chunks, 20 MB: what an unbounded reader would take


class Body(httpx.AsyncByteStream):
    def __init__(self, chunks, delay=0.0):
        self.chunks, self.delay, self.served = chunks, delay, 0

    async def __aiter__(self):
        for c in self.chunks:
            if self.delay:
                await asyncio.sleep(self.delay)
            self.served += 1
            yield c


@pytest.fixture
def serve(monkeypatch):
    """serve(handler): every AsyncClient answers from `handler`; no cache."""
    real = httpx.AsyncClient
    for mod in (http_client, fingerprints, takeover):
        monkeypatch.setattr(mod, "cache_get", lambda *a, **k: None)
        monkeypatch.setattr(mod, "cache_set", lambda *a, **k: None)

    def install(handler):
        monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(
            **{k: v for k, v in kw.items() if k != "verify"}, transport=httpx.MockTransport(handler)))
    return install


TOOLS = {
    "website_extract": lambda: website_enrich.extract("http://example.com/"),
    "dom_fingerprints": lambda: fingerprints.extract_from_url("http://example.com/"),
    "dom_fingerprints_urlscan": lambda: fingerprints.extract_from_urlscan("some-uuid"),
    "takeover_check": lambda: takeover.check_host("example.com"),
}


@pytest.mark.parametrize("tool", TOOLS)
def test_a_long_page_is_not_read_to_its_end(serve, tool):
    bodies = []

    def handler(request):
        bodies.append(Body([b"<title>t</title>"] + [CHUNK] * SERVED_MAX))
        return httpx.Response(200, stream=bodies[-1])
    serve(handler)
    out = asyncio.run(TOOLS[tool]())
    assert "error" not in out
    assert bodies and all(b.served <= 45 for b in bodies)
    if tool.startswith("dom_"):
        assert out["title"] == "t" and out["truncated"] is True and out["favicon_hash"] is None


@pytest.mark.parametrize("tool", TOOLS)
def test_a_redirect_body_is_not_read(serve, tool):
    hops = []

    def handler(request):
        if request.url.path == "/end" or "favicon" in request.url.path:
            return httpx.Response(200, stream=Body([b"<title>end</title>"]))
        hops.append(Body([CHUNK] * SERVED_MAX))
        return httpx.Response(302, headers={"location": "/end"}, stream=hops[-1])
    serve(handler)
    out = asyncio.run(TOOLS[tool]())
    assert hops and all(h.served <= 2 for h in hops)
    if tool != "takeover_check":  # that one never follows
        assert out["title"] == "end"


@pytest.mark.parametrize("tool", ["website_extract", "dom_fingerprints", "takeover_check"])
def test_a_slow_page_ends_at_the_deadline(serve, monkeypatch, tool):
    real = http_client.fetch_page
    fast = lambda *a, **k: real(*a, **{**k, "deadline": 0.2})  # noqa: E731
    for mod in (http_client, fingerprints, takeover):
        monkeypatch.setattr(mod, "fetch_page", fast)
    serve(lambda request: httpx.Response(200, stream=Body([b"a"] * 100, delay=0.05)))
    start = time.monotonic()
    out = asyncio.run(TOOLS[tool]())
    assert time.monotonic() - start < 2
    assert "ReadTimeout" in str(out) or "no complete answer" in str(out)


def _page(response, **kw):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: response)) as c:
            return await http_client.fetch_page(c, "http://example.com/", **kw)
    return asyncio.run(go())


def _raw_deflate(data):
    c = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return c.compress(data) + c.flush()


PACKERS = {"gzip": gzip.compress, "deflate": zlib.compress, "raw deflate": _raw_deflate}


@pytest.mark.parametrize("packer", PACKERS)
def test_the_limit_counts_decoded_bytes(packer):
    pack, header = PACKERS[packer], {"content-encoding": packer.split()[-1]}
    big = _page(httpx.Response(200, headers=header, stream=Body([pack(b"a" * 5_000_000)])), max_bytes=1000)
    assert big.truncated and big.content == b"a" * 1000
    packed = pack("héllo".encode())
    small = _page(httpx.Response(200, headers=header, stream=Body([packed[:4], packed[4:]])))
    assert (small.text, small.truncated) == ("héllo", False)


def test_a_body_of_exactly_the_limit_is_whole():
    p = _page(httpx.Response(200, stream=Body([b"abc", b"de"])), max_bytes=5)
    assert (p.content, p.truncated) == (b"abcde", False)


@pytest.mark.parametrize("coding", ["br", "gzip, gzip"])
def test_an_encoding_we_did_not_accept_is_refused(coding):
    with pytest.raises(httpx.DecodingError):
        _page(httpx.Response(200, headers={"content-encoding": coding}, stream=Body([b"x"])))


@pytest.mark.parametrize("charset,raw,text", [
    ("iso-8859-1", b"\xe9", "é"), ('"UTF-8"', "é".encode(), "é"), ("nope", b"ok", "ok"),
    ("bz2_codec", b"ok", "ok"), ("punycode", b"ok-", "ok-")])
def test_the_charset_of_the_headers(charset, raw, text):
    r = httpx.Response(200, headers={"content-type": f"text/html; charset={charset}"}, stream=Body([raw]))
    assert _page(r).text == text


def test_redirects_are_counted():
    r = httpx.Response(302, headers={"location": "/again"})
    with pytest.raises(httpx.TooManyRedirects):
        _page(r)
