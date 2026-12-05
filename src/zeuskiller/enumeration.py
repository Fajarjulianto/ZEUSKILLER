from __future__ import annotations

import asyncio
import re
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx

_DNS_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "NS": 2, "MX": 15}
_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)


def _valid_root_domain(value: str) -> str | None:
    root = value.strip().rstrip(".").casefold()
    labels = root.split(".")
    if len(labels) < 2 or not all(_DOMAIN_LABEL.fullmatch(label) for label in labels):
        return None
    return root


@dataclass
class DomainIntelligence:
    root_domain: str
    a_records: list[str]
    aaaa_records: list[str]
    cname_records: list[str]
    ns_records: list[str]
    mx_records: list[str]
    passive_subdomains: list[str]
    registrar_name: str | None
    abuse_emails: list[str]
    domain_created_at: str | None
    enumerated_at_utc: str


class PassiveEnumerator:
    """Collect public DNS, certificate-transparency, and RDAP observations."""

    def __init__(
        self,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 12.0,
    ):
        self.transport = transport
        self.timeout = timeout

    @asynccontextmanager
    async def _client(self):
        client = httpx.AsyncClient(
            transport=self.transport,
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(self.timeout),
        )
        try:
            yield client
        finally:
            if self.transport is None:
                await client.aclose()

    @staticmethod
    async def _json(
        client: httpx.AsyncClient,
        url: str,
        *,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any | None:
        try:
            response = await client.get(url, params=params, headers=headers)
            response.raise_for_status()
            return response.json()
        except (httpx.HTTPError, OSError, TimeoutError, ValueError):
            return None

    async def query_passive_dns(self, domain: str) -> dict[str, list[str]]:
        result: dict[str, list[str]] = {
            rtype.lower() + "_records": [] for rtype in _DNS_TYPES
        }
        root = _valid_root_domain(domain)
        if root is None:
            return result

        async def query_type(client: httpx.AsyncClient, rtype: str) -> list[str]:
            params = {"name": root, "type": rtype}
            payload = await self._json(client, "https://dns.google/resolve", params=params)
            if (
                not isinstance(payload, dict)
                or not isinstance(payload.get("Answer", []), list)
                or payload.get("Status", 0) != 0
            ):
                payload = await self._json(
                    client,
                    "https://cloudflare-dns.com/dns-query",
                    params=params,
                    headers={"accept": "application/dns-json"},
                )
            if (
                not isinstance(payload, dict)
                or not isinstance(payload.get("Answer", []), list)
                or payload.get("Status", 0) != 0
            ):
                return []
            answers = []
            for answer in payload.get("Answer", []):
                if (
                    isinstance(answer, dict)
                    and answer.get("type") == _DNS_TYPES[rtype]
                    and isinstance(answer.get("data"), str)
                    and answer["data"].strip()
                ):
                    answers.append(answer["data"].strip())
            return sorted(set(answers), key=str.casefold)

        try:
            async with self._client() as client:
                values = await asyncio.gather(
                    *(query_type(client, rtype) for rtype in _DNS_TYPES)
                )
            for rtype, records in zip(_DNS_TYPES, values, strict=True):
                result[rtype.lower() + "_records"] = records
        except (httpx.HTTPError, OSError, TimeoutError):
            pass
        return result

    async def query_passive_subdomains(
        self, root_domain: str, limit: int = 50
    ) -> list[str]:
        if limit <= 0:
            return []
        root = _valid_root_domain(root_domain)
        if root is None:
            return []
        try:
            async with self._client() as client:
                payload = await self._json(
                    client,
                    "https://crt.sh/",
                    params={"q": f"%.{root}", "output": "json"},
                )
        except (httpx.HTTPError, OSError, TimeoutError):
            return []
        if not isinstance(payload, list):
            return []

        found: set[str] = set()
        for item in payload:
            if not isinstance(item, dict):
                continue
            names = [item.get("name_value"), item.get("common_name")]
            for raw in names:
                if not isinstance(raw, str):
                    continue
                for candidate in raw.splitlines():
                    name = candidate.strip().removeprefix("*.").rstrip(".").casefold()
                    labels = name.split(".")
                    if (
                        name != root
                        and name.endswith("." + root)
                        and all(_DOMAIN_LABEL.fullmatch(label) for label in labels)
                    ):
                        found.add(name)
        return sorted(found, key=str.casefold)[:limit]

    async def query_rdap(self, root_domain: str) -> dict[str, Any]:
        output: dict[str, Any] = {
            "registrar_name": None,
            "abuse_emails": [],
            "domain_created_at": None,
        }
        root = _valid_root_domain(root_domain)
        if root is None:
            return output
        try:
            async with self._client() as client:
                payload = await self._json(
                    client, f"https://rdap.org/domain/{root}"
                )
        except (httpx.HTTPError, OSError, TimeoutError):
            return output
        if not isinstance(payload, dict):
            return output

        abuse_emails: set[str] = set()
        entities = payload.get("entities", [])
        pending = list(entities) if isinstance(entities, list) else []
        visited: set[int] = set()
        while pending:
            entity = pending.pop()
            if not isinstance(entity, dict) or id(entity) in visited:
                continue
            visited.add(id(entity))
            raw_roles = entity.get("roles", [])
            if not isinstance(raw_roles, list):
                raw_roles = []
            roles = {
                role.casefold()
                for role in raw_roles
                if isinstance(role, str)
            }
            card = entity.get("vcardArray")
            properties = card[1] if isinstance(card, list) and len(card) > 1 else []
            entity_name = None
            emails: list[str] = []
            if isinstance(properties, list):
                for prop in properties:
                    if not isinstance(prop, list) or len(prop) < 4:
                        continue
                    key = str(prop[0]).casefold()
                    value = prop[3]
                    if key == "fn" and isinstance(value, str):
                        entity_name = value.strip() or entity_name
                    elif key == "org":
                        values = value if isinstance(value, list) else [value]
                        entity_name = next(
                            (str(part).strip() for part in values if str(part).strip()),
                            entity_name,
                        )
                    elif key == "email" and isinstance(value, str) and "@" in value:
                        emails.append(value.strip())
            if "registrar" in roles and entity_name and not output["registrar_name"]:
                output["registrar_name"] = entity_name
            for email in emails:
                if "abuse" in roles or email.casefold().startswith("abuse@"):
                    abuse_emails.add(email)
            children = entity.get("entities", [])
            if isinstance(children, list):
                pending.extend(children)

        output["abuse_emails"] = sorted(abuse_emails, key=str.casefold)
        events = payload.get("events", [])
        for event in events if isinstance(events, list) else []:
            if (
                isinstance(event, dict)
                and str(event.get("eventAction", "")).casefold() == "registration"
                and isinstance(event.get("eventDate"), str)
            ):
                output["domain_created_at"] = event["eventDate"]
                break
        return output

    async def enumerate_domain(
        self, root_domain: str, include_subdomains: bool = True
    ) -> DomainIntelligence:
        dns_result, subdomains, rdap = await asyncio.gather(
            self.query_passive_dns(root_domain),
            self.query_passive_subdomains(root_domain) if include_subdomains else _empty_list(),
            self.query_rdap(root_domain),
        )
        return DomainIntelligence(
            root_domain=root_domain,
            a_records=dns_result["a_records"],
            aaaa_records=dns_result["aaaa_records"],
            cname_records=dns_result["cname_records"],
            ns_records=dns_result["ns_records"],
            mx_records=dns_result["mx_records"],
            passive_subdomains=subdomains,
            registrar_name=rdap["registrar_name"],
            abuse_emails=rdap["abuse_emails"],
            domain_created_at=rdap["domain_created_at"],
            enumerated_at_utc=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        )


async def _empty_list() -> list[str]:
    return []
