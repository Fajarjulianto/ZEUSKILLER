from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from .storage import StateStorage

_CATEGORY_ORDER = (
    "gambling",
    "illegal_goods",
    "pirated_movies",
    "pirated_games",
    "defacement",
    "phishing",
    "clean",
)
_SIGNAL_WEIGHTS = {
    "payment": 0.75,
    "contact": 0.70,
    "tracker": 0.40,
    "ad_network": 0.30,
    "infra": 0.45,
}


@dataclass
class ClusterMember:
    url_id: int
    root_domain: str
    match_reasons: list[str] = field(default_factory=list)


@dataclass
class SyndicateCluster:
    cluster_id: str
    primary_category: str
    cluster_label: str
    member_count: int
    pivot_payments: list[str]
    pivot_contacts: list[str]
    pivot_trackers: list[str]
    pivot_ad_networks: list[str]
    pivot_infra: list[str]
    abuse_emails: list[str]
    confidence_score: float
    members: list[ClusterMember]


@dataclass
class _DomainEvidence:
    root_domain: str
    url_id: int
    representative_strength: int = -1
    categories: list[tuple[str, float]] = field(default_factory=list)
    signals: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    abuse_emails: set[str] = field(default_factory=set)


class _DisjointSet:
    def __init__(self, values: list[str]):
        self.parent = {value: value for value in values}
        self.rank = dict.fromkeys(values, 0)

    def find(self, value: str) -> str:
        parent = self.parent[value]
        if parent != value:
            self.parent[value] = self.find(parent)
        return self.parent[value]

    def union(self, left: str, right: str) -> None:
        left_root, right_root = self.find(left), self.find(right)
        if left_root == right_root:
            return
        if self.rank[left_root] < self.rank[right_root]:
            left_root, right_root = right_root, left_root
        self.parent[right_root] = left_root
        if self.rank[left_root] == self.rank[right_root]:
            self.rank[left_root] += 1


def _json_strings(value: Any, label: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Bukti klaster {label} bukan JSON valid") from exc
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"Bukti klaster {label} harus berupa daftar string")
    return value


def _normalized(value: str) -> str:
    return " ".join(value.split()).casefold()


def _domain_evidence(rows: list[dict[str, Any]]) -> dict[str, _DomainEvidence]:
    domains: dict[str, _DomainEvidence] = {}
    for row in rows:
        root_domain = row.get("root_domain")
        url_id = row.get("url_id")
        if not isinstance(root_domain, str) or not root_domain or not isinstance(url_id, int):
            raise ValueError("Rekaman bukti klaster kehilangan domain atau url_id")
        evidence = domains.setdefault(
            root_domain.casefold(),
            _DomainEvidence(root_domain=root_domain.casefold(), url_id=url_id),
        )

        category = row.get("primary_category")
        confidence = row.get("scan_confidence")
        if isinstance(category, str) and category.casefold() in _CATEGORY_ORDER:
            score = (
                float(confidence)
                if isinstance(confidence, (int, float)) and not isinstance(confidence, bool)
                else 0.0
            )
            evidence.categories.append((category.casefold(), score))

        payments = _json_strings(row.get("payment_endpoints_json"), "payment")
        contacts = _json_strings(row.get("contact_handles_json"), "contact")
        trackers = _json_strings(row.get("tracker_ids_json"), "tracker")
        ad_networks = _json_strings(row.get("ad_networks_json"), "ad_network")
        assets = _json_strings(row.get("asset_domain_hashes_json"), "asset_domain")
        artifact_sans = _json_strings(row.get("artifact_tls_san_domains_json"), "artifact_tls_san")
        domain_sans = _json_strings(row.get("domain_tls_san_domains_json"), "domain_tls_san")
        infra_lists = {
            "a": _json_strings(row.get("a_records_json"), "a_record"),
            "aaaa": _json_strings(row.get("aaaa_records_json"), "aaaa_record"),
            "cname": _json_strings(row.get("cname_records_json"), "cname"),
            "ns": _json_strings(row.get("ns_records_json"), "ns"),
            "mx": _json_strings(row.get("mx_records_json"), "mx"),
        }
        abuse_emails = _json_strings(row.get("abuse_emails_json"), "abuse_email")
        certs = (
            row.get("artifact_tls_cert_sha256"),
            row.get("domain_tls_cert_sha256"),
        )
        theme = row.get("theme_fingerprint")

        for payment in payments:
            normalized = _normalized(payment)
            if re.search(r"\d{6,}", normalized):
                evidence.signals["payment"].add(normalized)
        for contact in contacts:
            normalized = _normalized(contact)
            if len(normalized) >= 5:
                evidence.signals["contact"].add(normalized)
        for tracker in trackers:
            normalized = _normalized(tracker)
            if normalized:
                evidence.signals["tracker"].add(normalized)
        for network in ad_networks:
            normalized = _normalized(network)
            if normalized:
                evidence.signals["ad_network"].add(normalized)
        for cert in certs:
            if isinstance(cert, str) and cert.strip():
                evidence.signals["infra"].add("tls_cert:" + _normalized(cert))
        for san in set(artifact_sans + domain_sans):
            if san.strip():
                evidence.signals["infra"].add("tls_san:" + _normalized(san))
        if isinstance(theme, str) and theme.strip():
            evidence.signals["infra"].add("theme:" + _normalized(theme))
        for asset in assets:
            if asset.strip():
                evidence.signals["infra"].add("asset_domain_hash:" + _normalized(asset))
        for kind, values in infra_lists.items():
            for value in values:
                normalized = _normalized(value)
                if normalized:
                    evidence.signals["infra"].add(f"{kind}:{normalized}")
        evidence.abuse_emails.update(_normalized(email) for email in abuse_emails if email.strip())

        strength = sum(len(values) for values in evidence.signals.values())
        if strength > evidence.representative_strength or (
            strength == evidence.representative_strength and url_id < evidence.url_id
        ):
            evidence.url_id = url_id
            evidence.representative_strength = strength
    return domains


class SyndicateClusterEngine:
    def __init__(self, storage: StateStorage):
        self.storage = storage

    def build_clusters(self, *, persist: bool = True) -> list[SyndicateCluster]:
        domains = _domain_evidence(self.storage.get_cluster_evidence())
        token_domains: dict[tuple[str, str], set[str]] = defaultdict(set)
        for domain, evidence in domains.items():
            for signal_type, values in evidence.signals.items():
                for value in values:
                    token_domains[(signal_type, value)].add(domain)

        disjoint_set = _DisjointSet(sorted(domains))
        shared_tokens = {
            token: members for token, members in token_domains.items() if len(members) > 1
        }
        for linked_members in shared_tokens.values():
            ordered = sorted(linked_members)
            for member in ordered[1:]:
                disjoint_set.union(ordered[0], member)

        components: dict[str, list[str]] = defaultdict(list)
        for domain in sorted(domains):
            components[disjoint_set.find(domain)].append(domain)

        clusters: list[SyndicateCluster] = []
        for component_members in components.values():
            if len(component_members) < 2:
                continue
            member_set = set(component_members)
            shared: dict[str, set[str]] = defaultdict(set)
            member_reasons: dict[str, set[str]] = defaultdict(set)
            for (signal_type, value), linked_domains in shared_tokens.items():
                relevant = member_set.intersection(linked_domains)
                if len(relevant) < 2:
                    continue
                shared[signal_type].add(value)
                reason = f"{signal_type}:{value}"
                for domain in relevant:
                    member_reasons[domain].add(reason)

            categories = [
                category
                for domain in component_members
                for category, _ in domains[domain].categories
                if category != "clean"
            ]
            if not categories:
                categories = [
                    category
                    for domain in component_members
                    for category, _ in domains[domain].categories
                ]
            primary_category = Counter(categories).most_common(1)[0][0] if categories else "clean"
            cluster_id = (
                "sc-"
                + hashlib.sha256(
                    json.dumps(sorted(component_members), separators=(",", ":")).encode("utf-8")
                ).hexdigest()[:20]
            )
            strengths = [
                _SIGNAL_WEIGHTS[signal_type]
                for signal_type, values in shared.items()
                if values and signal_type in _SIGNAL_WEIGHTS
            ]
            confidence = min(
                0.99,
                1
                - math.prod(1 - value for value in strengths)
                + min(0.10, 0.025 * (len(component_members) - 2)),
            )
            member_records = [
                ClusterMember(
                    url_id=domains[domain].url_id,
                    root_domain=domain,
                    match_reasons=sorted(member_reasons[domain]),
                )
                for domain in sorted(component_members)
            ]
            clusters.append(
                SyndicateCluster(
                    cluster_id=cluster_id,
                    primary_category=primary_category,
                    cluster_label=f"Klaster korelasi potensial: {primary_category}",
                    member_count=len(member_records),
                    pivot_payments=sorted(shared["payment"]),
                    pivot_contacts=sorted(shared["contact"]),
                    pivot_trackers=sorted(shared["tracker"]),
                    pivot_ad_networks=sorted(shared["ad_network"]),
                    pivot_infra=sorted(shared["infra"]),
                    abuse_emails=sorted(
                        {
                            email
                            for domain in component_members
                            for email in domains[domain].abuse_emails
                        }
                    ),
                    confidence_score=round(confidence, 3),
                    members=member_records,
                )
            )

        clusters.sort(key=lambda cluster: cluster.cluster_id)
        if persist:
            self.storage.save_syndicate_clusters(clusters)
        return clusters

    def cluster(self, *, persist: bool = True) -> list[SyndicateCluster]:
        return self.build_clusters(persist=persist)


def build_syndicate_clusters(
    storage: StateStorage, *, persist: bool = True
) -> list[SyndicateCluster]:
    return SyndicateClusterEngine(storage).build_clusters(persist=persist)
