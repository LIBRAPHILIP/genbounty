"""Fetch verified contract source from Sourcify or Etherscan.

The address and chain are inputs. The source text is evidence, not a verdict.
"""

from __future__ import annotations

import json
import os
from urllib.parse import urlencode
from urllib.request import Request, urlopen


_SOURCIFY = "https://sourcify.dev/server/v2/contract/{chain}/{address}"
_CHAIN_IDS = {
    "ethereum": "1",
    "eth": "1",
    "1": "1",
    "base": "8453",
    "optimism": "10",
    "arbitrum": "42161",
    "polygon": "137",
    "bsc": "56",
}


def chain_id(name: str) -> str:
    return _CHAIN_IDS.get(str(name or "ethereum").lower(), "1")


def fetch_source(address: str, chain: str = "ethereum", timeout: float = 15) -> dict:
    address = address.strip()
    cid = chain_id(chain)
    sourcify = _get_json(_SOURCIFY.format(chain=cid, address=address), timeout)
    files = _sourcify_files(sourcify)
    if files:
        return {"provider": "sourcify", "chain_id": cid, "address": address, "files": files, "abi": []}
    key = os.environ.get("ETHERSCAN_API_KEY", "")
    if not key:
        return {
            "provider": "none",
            "chain_id": cid,
            "address": address,
            "files": {},
            "note": "Sourcify had no match and ETHERSCAN_API_KEY is unset.",
        }
    query = urlencode(
        {
            "module": "contract",
            "action": "getsourcecode",
            "address": address,
            "apikey": key,
        }
    )
    host = "https://api.etherscan.io/api" if cid == "1" else f"https://api.etherscan.io/v2/api?chainid={cid}&"
    url = host + ("?" if "?" not in host else "") + query if cid == "1" else host + query
    payload = _get_json(url, timeout)
    return {"provider": "etherscan", "chain_id": cid, "address": address, "files": _etherscan_files(payload), "raw_status": payload.get("status") if isinstance(payload, dict) else ""}


def _get_json(url: str, timeout: float):
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "GenBountyScanner/1.0"})
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.loads(response.read(1_000_000).decode("utf-8", errors="replace"))
    except Exception as exc:
        return {"error": str(exc)[:200]}


def _sourcify_files(payload) -> dict:
    if not isinstance(payload, dict):
        return {}
    sources = payload.get("sources") or payload.get("compilation", {}).get("sources") if isinstance(payload.get("compilation"), dict) else None
    if not isinstance(sources, dict):
        # v2 shape: {"files": [{"name", "content"}]}
        files = payload.get("files")
        if isinstance(files, list):
            return {str(item.get("name") or f"file{i}.sol"): str(item.get("content") or "") for i, item in enumerate(files) if isinstance(item, dict)}
        return {}
    found = {}
    for name, meta in sources.items():
        if isinstance(meta, dict) and meta.get("content"):
            found[str(name)] = str(meta["content"])
    return found


def _etherscan_files(payload) -> dict:
    if not isinstance(payload, dict):
        return {}
    result = payload.get("result")
    if isinstance(result, list) and result:
        row = result[0]
    elif isinstance(result, dict):
        row = result
    else:
        return {}
    if not isinstance(row, dict):
        return {}
    source = row.get("SourceCode") or ""
    name = row.get("ContractName") or "Contract.sol"
    if isinstance(source, str) and source.startswith("{{"):
        try:
            bundle = json.loads(source[1:-1] if source.startswith("{{") else source)
            sources = bundle.get("sources") if isinstance(bundle, dict) else None
            if isinstance(sources, dict):
                return {key: str(value.get("content") or "") for key, value in sources.items() if isinstance(value, dict)}
        except Exception:
            pass
    if isinstance(source, str) and source.strip():
        return {str(name) + ".sol": source}
    return {}
