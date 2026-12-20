"""SPF record parsing and DNS lookup counting (RFC 7208 subset, offline)."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

QUALIFIERS = "+-~?"
MECHANISMS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
MODIFIERS = {"redirect", "exp"}
LOOKUP_KINDS = {"include", "a", "mx", "ptr", "exists", "redirect"}
NAME_RE = re.compile(r"^[a-z0-9_.-]+$", re.I)
CIDR_RE = re.compile(r"^(\d{1,3})(?:/(\d{1,3}))?$")


@dataclass(frozen=True)
class SpfTerm:
    raw: str
    qualifier: str
    kind: str  # mechanism name, modifier name or "unknown"
    value: str
    valid: bool
    reason: str = ""


@dataclass(frozen=True)
class SpfRecord:
    value: str
    terms: tuple[SpfTerm, ...]
    all_qualifier: str | None  # "+", "-", "~", "?" or None when no all term
    redirect: str | None


@dataclass(frozen=True)
class LookupReport:
    total: int
    chain: tuple[str, ...]
    overflow: bool


def _valid_domain(value: str) -> bool:
    if not value:
        return False
    v = value.strip(".")
    if not v or len(v) > 253:
        return False
    if not NAME_RE.match(v):
        return False
    if ".." in v or v.startswith("-") or v.endswith("-"):
        return False
    return True


def _valid_cidr(cidr: str, maximum: int) -> bool:
    if not cidr.isdigit():
        return False
    return 0 <= int(cidr) <= maximum


def _parse_a_mx(rest: str | None, pre_cidr: str | None) -> tuple[bool, str, str]:
    """Return (valid, value, reason) for the a and mx mechanisms."""
    domain = ""
    cidr = pre_cidr or ""
    if rest is not None:
        if "/" in rest:
            domain, _, extra = rest.partition("/")
            if cidr:
                return False, rest, "duplicate CIDR on a/mx mechanism"
            cidr = extra
        else:
            domain = rest
        if domain and not _valid_domain(domain):
            return False, rest, "invalid domain after a/mx"
    if cidr:
        if "/" in cidr:
            first, _, second = cidr.partition("/")
            if not _valid_cidr(first, 32) or not _valid_cidr(second, 128):
                return False, rest or cidr, "invalid dual CIDR on a/mx"
        elif not _valid_cidr(cidr, 32):
            return False, rest or cidr, "invalid IPv4 CIDR on a/mx"
    return True, rest or "", ""


def _parse_term(token: str, state: dict) -> SpfTerm:
    raw = token
    if not token:
        return SpfTerm(raw, "+", "unknown", "", False, "empty term")
    qualifier = "+"
    body = token
    if token[0] in QUALIFIERS:
        qualifier = token[0]
        body = token[1:]
    if not body:
        return SpfTerm(raw, qualifier, "unknown", "", False, "qualifier without a mechanism")

    had_colon = ":" in body
    if had_colon:
        left, _, rest = body.partition(":")
        rest_value: str | None = rest
    elif "=" in body:
        left, _, rest = body.partition("=")
        rest_value = rest
    else:
        left, rest_value = body, None

    pre_cidr: str | None = None
    base = left
    if "/" in left:
        base, _, tail = left.partition("/")
        pre_cidr = tail
    kind = base.lower()

    if kind in MODIFIERS:
        if qualifier != "+" or token[0] in QUALIFIERS:
            return SpfTerm(raw, qualifier, kind, rest_value or "", False, "modifiers cannot have a qualifier")
        if not had_colon and "=" not in body:
            return SpfTerm(raw, qualifier, kind, "", False, f"{kind} requires =domain")
        if not rest_value or not _valid_domain(rest_value):
            return SpfTerm(raw, qualifier, kind, rest_value or "", False, f"{kind} needs a valid domain")
        if pre_cidr is not None:
            return SpfTerm(raw, qualifier, kind, rest_value, False, f"{kind} does not take a CIDR")
        if kind == "redirect":
            if state.get("redirect") is not None:
                return SpfTerm(raw, qualifier, kind, rest_value, False, "duplicate redirect modifier")
            state["redirect"] = rest_value.rstrip(".").lower()
        return SpfTerm(raw, qualifier, kind, rest_value, True)

    if kind not in MECHANISMS:
        return SpfTerm(raw, qualifier, "unknown", rest_value or "", False, f"unknown mechanism: {base}")

    if kind == "all":
        if rest_value is not None or pre_cidr is not None:
            return SpfTerm(raw, qualifier, kind, "", False, "all takes no value")
        if state.get("all") is not None:
            return SpfTerm(raw, qualifier, kind, "", False, "duplicate all mechanism")
        state["all"] = qualifier
        return SpfTerm(raw, qualifier, kind, "", True)

    if pre_cidr is not None and kind not in ("a", "mx"):
        return SpfTerm(raw, qualifier, kind, rest_value or "", False, f"{kind} does not take a CIDR")

    if kind == "include":
        if rest_value is None or not _valid_domain(rest_value):
            return SpfTerm(raw, qualifier, kind, rest_value or "", False, "include needs a valid domain")
        return SpfTerm(raw, qualifier, kind, rest_value, True)

    if kind in ("a", "mx"):
        ok, value, reason = _parse_a_mx(rest_value, pre_cidr)
        return SpfTerm(raw, qualifier, kind, value, ok, reason)

    if kind == "ptr":
        if rest_value is not None and not _valid_domain(rest_value):
            return SpfTerm(raw, qualifier, kind, rest_value, False, "invalid domain after ptr")
        return SpfTerm(raw, qualifier, kind, rest_value or "", True)

    if kind == "exists":
        if rest_value is None or not _valid_domain(rest_value):
            return SpfTerm(raw, qualifier, kind, rest_value or "", False, "exists needs a valid domain")
        return SpfTerm(raw, qualifier, kind, rest_value, True)

    # ip4 / ip6
    if the_ip := rest_value:
        try:
            network = ipaddress.ip_network(the_ip, strict=False)
        except ValueError:
            return SpfTerm(raw, qualifier, kind, the_ip, False, f"invalid {kind} address or prefix")
        wanted = 4 if kind == "ip4" else 6
        if network.version != wanted:
            return SpfTerm(raw, qualifier, kind, the_ip, False, f"{kind} value is not IPv{wanted}")
        return SpfTerm(raw, qualifier, kind, the_ip, True)
    return SpfTerm(raw, qualifier, kind, "", False, f"{kind} needs an address")


def parse_spf(value: str) -> SpfRecord:
    """Parse the mechanisms of one SPF record (value starts with v=spf1)."""
    tokens = value.split()[1:]  # drop the v=spf1 version token
    state: dict = {"all": None, "redirect": None}
    terms = tuple(_parse_term(token, state) for token in tokens)
    return SpfRecord(
        value=value,
        terms=terms,
        all_qualifier=state["all"],
        redirect=state["redirect"],
    )


def count_lookups(record: SpfRecord, domain: str, spf_by_domain: dict[str, list[str]]) -> LookupReport:
    """Count DNS lookups per RFC 7208 section 4.6.4, resolving nested includes offline."""
    chain: list[str] = []
    total = 0
    max_depth = 6

    def walk(rec: SpfRecord, current_domain: str, depth: int, stack: frozenset[str]) -> bool:
        nonlocal total
        for term in rec.terms:
            if not term.valid or term.kind not in LOOKUP_KINDS:
                continue
            total += 1
            if term.kind == "redirect":
                chain.append(f"redirect:{term.value.rstrip('.').lower()}")
            elif term.kind == "include":
                chain.append(f"include:{term.value.rstrip('.').lower()}")
            else:
                chain.append(term.raw)
            if total > 10:
                return True
            if term.kind in ("include", "redirect"):
                target = term.value.rstrip(".").lower()
                nested = spf_by_domain.get(target)
                if nested and target not in stack and depth < max_depth:
                    parsed = parse_spf(nested[0])
                    if walk(parsed, target, depth + 1, stack | {target}):
                        return True
            if term.kind == "redirect":
                continue
        return False

    walk(record, domain, 0, frozenset({domain}))
    return LookupReport(total=total, chain=tuple(chain), overflow=total > 10)
