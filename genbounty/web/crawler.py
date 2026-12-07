"""Async same-host crawler. It collects pages; it does not judge them."""

from __future__ import annotations

import asyncio
import re
from collections import deque
from urllib.parse import urldefrag, urljoin, urlparse

from genbounty.web.http import HttpClient, HttpResponse


_HREF = re.compile(r"""href=["']([^"'#]+)["']""", re.IGNORECASE)


async def crawl(start: str, client: HttpClient | None = None, max_pages: int = 8, concurrency: int = 4) -> list[HttpResponse]:
    client = client or HttpClient()
    origin = urlparse(start)
    seen = {urldefrag(start).url}
    queue: deque[str] = deque([urldefrag(start).url])
    pages: list[HttpResponse] = []

    async def fetch(url: str) -> HttpResponse:
        return await asyncio.to_thread(client.get, url)

    while queue and len(pages) < max_pages:
        batch = []
        while queue and len(batch) < concurrency and len(pages) + len(batch) < max_pages:
            batch.append(queue.popleft())
        results = await asyncio.gather(*(fetch(url) for url in batch))
        for page in results:
            pages.append(page)
            if page.status != 200 or not page.body:
                continue
            for match in _HREF.finditer(page.body):
                href = urljoin(page.url, match.group(1).strip())
                href = urldefrag(href).url
                parsed = urlparse(href)
                if parsed.scheme != "https" or parsed.netloc != origin.netloc:
                    continue
                if href in seen:
                    continue
                seen.add(href)
                if len(seen) <= max_pages * 3:
                    queue.append(href)
    return pages


def crawl_sync(start: str, client: HttpClient | None = None, max_pages: int = 8) -> list[HttpResponse]:
    return asyncio.run(crawl(start, client=client, max_pages=max_pages))
