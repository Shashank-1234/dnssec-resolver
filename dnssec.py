import sys
import time
from datetime import datetime

import dns.message
import dns.query
import dns.rdatatype
import dns.rcode
import dns.dnssec
import dns.name
import dns.flags
import dns.rrset
import dns.exception

from mydig import resolve as mydig_resolve, ROOT_SERVERS, get_glue_ips

VERIFIED = "verified"
NOT_SUPPORTED = "not_supported"
FAILED = "failed"
NXDOMAIN = "nxdomain"

TIMEOUT = 4.0
DEBUG = False

# hardcoded from  https://data.iana.org/root-anchors/root-anchors.xml
ROOT_DS_LIST = [
    (20326, 8, 2, bytes.fromhex("E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D")),
    (38696, 8, 2, bytes.fromhex("683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16")),
]

DIGEST_ALG = {1: "SHA1", 2: "SHA256", 4: "SHA384"}


def log(stage, msg):
    if DEBUG:
        print(f"[{stage}] {msg}")

def query_any(servers, qname, rdtype):
    for ns in servers:
        try:
            q = dns.message.make_query(qname, rdtype, want_dnssec=True)
            q.flags &= ~dns.flags.RD
            resp = dns.query.udp(q, ns, timeout=TIMEOUT)
            if resp.flags & dns.flags.TC:
                resp = dns.query.tcp(q, ns, timeout=TIMEOUT)
            if resp.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                return resp
        except Exception:
            continue
    return None


def get_rrset(resp, section, rdtype, name=None):
    for rrset in getattr(resp, section):
        if rrset.rdtype == rdtype and (name is None or rrset.name == name):
            return rrset
    return None


def get_rrsig(resp, section, covered_type, owner):
    for rrset in getattr(resp, section):
        if rrset.rdtype == dns.rdatatype.RRSIG and rrset.name == owner:
            for rr in rrset:
                if rr.type_covered == covered_type:
                    return rrset
    return None


def validate_rrset(rrset, rrsig, trusted_dnskeys):
    if not rrset or not rrsig or not trusted_dnskeys:
        raise dns.dnssec.ValidationFailure("Missing signed data or trusted keys")
    zone = trusted_dnskeys.name
    if not rrset.name.is_subdomain(zone):
        raise dns.dnssec.ValidationFailure("RRset outside authenticated zone")
    signatures = dns.rrset.RRset(rrsig.name, rrsig.rdclass, rrsig.rdtype)
    for sig in rrsig:
        # Wildcard expansion requires an additional denial proof; fail closed.
        if (sig.signer == zone and sig.type_covered == rrset.rdtype
                and sig.labels == len(rrset.name.labels) - 1):
            signatures.add(sig, rrsig.ttl)
    if not signatures:
        raise dns.dnssec.ValidationFailure("Wrong signer or unsupported wildcard")
    dns.dnssec.validate(rrset, signatures, {zone: trusted_dnskeys})


def resolve_ns_hostname(hostname):
    try:
        answers, _, _ = mydig_resolve(hostname, "A")
        for rrset in answers:
            if rrset.rdtype == dns.rdatatype.A:
                return [rr.address for rr in rrset]
    except Exception:
        pass
    return []


def ds_tuple(ds):
    return (ds.key_tag, ds.algorithm, ds.digest_type, ds.digest)


def nsec_types(record):
    return {window * 256 + index * 8 + bit
            for window, bitmap in record.windows
            for index, value in enumerate(bitmap)
            for bit in range(8) if value & (0x80 >> bit)}


def signed_nsec(resp, keys):
    records = []
    for rrset in resp.authority:
        if rrset.rdtype != dns.rdatatype.NSEC:
            continue
        sig = get_rrsig(resp, "authority", rrset.rdtype, rrset.name)
        try:
            validate_rrset(rrset, sig, keys)
            if all(r.next.is_subdomain(keys.name) for r in rrset):
                records.append(rrset)
        except dns.exception.DNSException:
            continue
    return records


def nsec_covers(rrset, name):
    owner, end = rrset.name.canonicalize(), rrset[0].next.canonicalize()
    name = name.canonicalize()
    if owner == end:
        return name != owner
    return owner < name < end if owner < end else name > owner or name < end


def validate_no_ds(resp, keys, child):
    # Exact NSEC proof at a delegation. NSEC3/opt-out is deliberately unsupported.
    for rrset in signed_nsec(resp, keys):
        if rrset.name == child:
            types = nsec_types(rrset[0])
            return (dns.rdatatype.NS in types and dns.rdatatype.DS not in types
                    and dns.rdatatype.SOA not in types)
    return False


def validate_nsec_nxdomain(resp, trusted_dnskeys):
    if not resp.question or resp.rcode() != dns.rcode.NXDOMAIN:
        return False
    qname = resp.question[0].name
    zone = trusted_dnskeys.name
    if not qname.is_subdomain(zone) or qname == zone:
        return False
    soa = get_rrset(resp, "authority", dns.rdatatype.SOA, zone)
    try:
        validate_rrset(soa, get_rrsig(resp, "authority", dns.rdatatype.SOA, zone),
                       trusted_dnskeys)
    except dns.exception.DNSException:
        return False
    records = signed_nsec(resp, trusted_dnskeys)
    # Do not cross a delegation or a DNAME, or assert NXDOMAIN for an existing
    # owner / empty nonterminal. This is conservative NSEC-only validation.
    for rr in records:
        types = nsec_types(rr[0])
        if rr.name.is_subdomain(qname) or rr[0].next.is_subdomain(qname):
            return False
        if qname.is_subdomain(rr.name) and rr.name != zone and (
                dns.rdatatype.DNAME in types or
                (dns.rdatatype.NS in types and dns.rdatatype.SOA not in types)):
            return False
    # NSEC endpoints also establish empty nonterminals at their ancestors.
    existing = {zone}
    for rr in records:
        for endpoint in (rr.name, rr[0].next):
            while endpoint.is_subdomain(zone):
                existing.add(endpoint)
                if endpoint == zone:
                    break
                endpoint = endpoint.parent()
    ancestors = [name for name in existing if qname.is_subdomain(name)]
    closest = max(ancestors, key=lambda n: len(n.labels))
    wildcard = dns.name.from_text("*", closest)
    return (any(nsec_covers(rr, qname) for rr in records)
            and any(nsec_covers(rr, wildcard) for rr in records))


def matches_root_anchor(dnskey):
    for (kt, alg, dt, dig) in ROOT_DS_LIST:
        alg_name = DIGEST_ALG.get(dt)
        if not alg_name:
            continue
        try:
            ds = dns.dnssec.make_ds(dns.name.root, dnskey, alg_name)
            if ds_tuple(ds) == (kt, alg, dt, dig):
                return True
        except Exception:
            continue
    return False


def verify_root_dnskeys(servers):
    for ns in servers:
        try:
            q = dns.message.make_query(".", dns.rdatatype.DNSKEY, want_dnssec=True)
            q.flags &= ~dns.flags.RD
            resp = dns.query.udp(q, ns, timeout=TIMEOUT)
            if resp.flags & dns.flags.TC:
                resp = dns.query.tcp(q, ns, timeout=TIMEOUT)
        except Exception:
            continue
        if not resp:
            continue

        dnskey_rrset = get_rrset(resp, "answer", dns.rdatatype.DNSKEY, dns.name.root)
        rrsig = get_rrsig(resp, "answer", dns.rdatatype.DNSKEY, dns.name.root)
        if not dnskey_rrset or not rrsig:
            continue

        if not any(matches_root_anchor(k) for k in dnskey_rrset):
            continue

        try:
            matching = dns.rrset.RRset(dnskey_rrset.name, dnskey_rrset.rdclass,
                                       dnskey_rrset.rdtype)
            for key in dnskey_rrset:
                if matches_root_anchor(key):
                    matching.add(key, dnskey_rrset.ttl)
            validate_rrset(dnskey_rrset, rrsig, matching)
            log("root", "verified DNSKEY")
            return dnskey_rrset
        except Exception:
            continue
    return None


def verify_ds(resp, parent_keys, child_zone):
    ds_rrset = get_rrset(resp, "authority", dns.rdatatype.DS, child_zone)
    if not ds_rrset:
        return None, NOT_SUPPORTED if validate_no_ds(resp, parent_keys, child_zone) else FAILED

    ds_rrsig = get_rrsig(resp, "authority", dns.rdatatype.DS, child_zone)
    if not ds_rrsig:
        return None, FAILED

    try:
        validate_rrset(ds_rrset, ds_rrsig, parent_keys)
        log("delegation", f"verified DS for {child_zone}")
        return ds_rrset, "ok"
    except Exception:
        return None, FAILED


def ds_matching_keys(child_zone, dnskey_rrset, ds_rrset):
    matching = dns.rrset.RRset(child_zone, dnskey_rrset.rdclass, dnskey_rrset.rdtype)
    for key in dnskey_rrset:
        if not key.flags & 256 or key.protocol != 3:
            continue
        for ds in ds_rrset:
            try:
                calc = dns.dnssec.make_ds(child_zone, key, ds.digest_type)
                if ds_tuple(calc) == ds_tuple(ds):
                    matching.add(key, dnskey_rrset.ttl)
            except (dns.exception.DNSException, ValueError):
                continue
    return matching


def ksk_matches_ds(child_zone, dnskey_rrset, ds_rrset):
    return bool(ds_matching_keys(child_zone, dnskey_rrset, ds_rrset))


def fetch_child_dnskeys(child_zone, servers, ds_rrset):
    resp = query_any(servers, str(child_zone), dns.rdatatype.DNSKEY)
    if not resp:
        return None

    dnskey_rrset = get_rrset(resp, "answer", dns.rdatatype.DNSKEY, child_zone)
    rrsig = get_rrsig(resp, "answer", dns.rdatatype.DNSKEY, child_zone)
    if not dnskey_rrset or not rrsig:
        return None

    if not ksk_matches_ds(child_zone, dnskey_rrset, ds_rrset):
        return None

    try:
        validate_rrset(dnskey_rrset, rrsig,
                       ds_matching_keys(child_zone, dnskey_rrset, ds_rrset))
        log("zone", f"verified DNSKEY for {child_zone}")
        return dnskey_rrset
    except Exception:
        return None

def verify_trust_chain(domain, _aliases=None):
    if not domain.endswith("."):
        domain += "."

    aliases = set() if _aliases is None else _aliases
    canonical = dns.name.from_text(domain).canonicalize()
    if canonical in aliases or len(aliases) >= 32:
        return None, FAILED
    aliases.add(canonical)
    log("start", f"DNSSEC resolution for {domain}")

    servers = ROOT_SERVERS

    trusted_dnskeys = verify_root_dnskeys(servers)
    if not trusted_dnskeys:
        return None, FAILED

    for _ in range(128):
        resp = query_any(servers, domain, dns.rdatatype.A)
        if not resp:
            return None, FAILED

        if resp.rcode() == dns.rcode.NXDOMAIN:
            if validate_nsec_nxdomain(resp, trusted_dnskeys):
                log("nxdomain", "verified NSEC denial")
                return None, NXDOMAIN
            return None, FAILED

        if resp.answer:
            qname = dns.name.from_text(domain)

            a_rrset = get_rrset(resp, "answer", dns.rdatatype.A, qname)
            if a_rrset:
                rrsig = get_rrsig(resp, "answer", dns.rdatatype.A, qname)
                if not rrsig:
                    return None, FAILED
                try:
                    validate_rrset(a_rrset, rrsig, trusted_dnskeys)
                    log("answer", "verified A RRset")
                    return a_rrset[0].address, VERIFIED
                except Exception:
                    return None, FAILED

            cname_rrset = get_rrset(resp, "answer", dns.rdatatype.CNAME, qname)
            if cname_rrset:
                rrsig = get_rrsig(resp, "answer", dns.rdatatype.CNAME, qname)
                if not rrsig:
                    return None, FAILED
                try:
                    validate_rrset(cname_rrset, rrsig, trusted_dnskeys)
                    log("answer", "verified CNAME, following target")
                    return verify_trust_chain(str(cname_rrset[0].target), aliases)
                except Exception:
                    return None, FAILED

        ns_rrset = get_rrset(resp, "authority", dns.rdatatype.NS)
        if not ns_rrset:
            return None, FAILED

        child_zone = ns_rrset.name
        if (child_zone == trusted_dnskeys.name
                or not child_zone.is_subdomain(trusted_dnskeys.name)
                or not dns.name.from_text(domain).is_subdomain(child_zone)):
            return None, FAILED

        ds_rrset, status = verify_ds(resp, trusted_dnskeys, child_zone)
        if status == NOT_SUPPORTED:
            log("delegation", f"no DS for {child_zone}, insecure")
            return None, NOT_SUPPORTED
        if status != "ok":
            return None, FAILED

        next_servers = get_glue_ips(resp, trusted_dnskeys.name)
        if not next_servers:
            for ns_rr in ns_rrset:
                next_servers = resolve_ns_hostname(str(ns_rr.target))
                if next_servers:
                    break
        if not next_servers:
            return None, FAILED

        child_dnskeys = fetch_child_dnskeys(child_zone, next_servers, ds_rrset)
        if not child_dnskeys:
            return None, FAILED

        trusted_dnskeys = child_dnskeys
        servers = next_servers
    return None, FAILED


def main():
    if len(sys.argv) != 2:
        print("Usage: python dnssec.py <domain>")
        sys.exit(1)

    domain = sys.argv[1]
    start_time = time.time()

    ip, status = verify_trust_chain(domain)
    elapsed_ms = int((time.time() - start_time) * 1000)

    print()
    print(f"QUESTION SECTION: {domain.rstrip('.')}. IN A")
    print("ANSWER SECTION:")

    if status == VERIFIED:
        print(f"{domain.rstrip('.')}. IN A {ip}\n")
        print(f"Query time: {elapsed_ms} msec")
        print(f"WHEN: {datetime.now().strftime('%a %b %d %H:%M:%S %Y')}\n")
        print("DNSSEC Verification: SUCCESS")
    elif status == NOT_SUPPORTED:
        print("(No DNSSEC records)\n")
        print(f"Query time: {elapsed_ms} msec")
        print(f"WHEN: {datetime.now().strftime('%a %b %d %H:%M:%S %Y')}\n")
        print("DNSSEC not supported")
    elif status == NXDOMAIN:
        print("(NXDOMAIN - verified denial of existence)\n")
        print(f"Query time: {elapsed_ms} msec")
        print(f"WHEN: {datetime.now().strftime('%a %b %d %H:%M:%S %Y')}\n")
        print("DNSSEC Verification: NXDOMAIN")
    else:
        print("(Verification failed)\n")
        print(f"Query time: {elapsed_ms} msec")
        print(f"WHEN: {datetime.now().strftime('%a %b %d %H:%M:%S %Y')}\n")
        print("DNSSec verification failed")


if __name__ == "__main__":
    main()
