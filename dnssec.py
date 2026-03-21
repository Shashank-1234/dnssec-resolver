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
            if resp:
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
    signer = rrsig[0].signer
    dns.dnssec.validate(rrset, rrsig, {signer: trusted_dnskeys})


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


def validate_nsec_nxdomain(resp, trusted_dnskeys):
    validated_any = False
    
    for rrset in resp.authority:
        if rrset.rdtype == dns.rdatatype.SOA:
            rrsig = get_rrsig(resp, "authority", dns.rdatatype.SOA, rrset.name)
            if rrsig:
                try:
                    validate_rrset(rrset, rrsig, trusted_dnskeys)
                except Exception:
                    return False
            break
    
    for rrset in resp.authority:
        if rrset.rdtype not in [dns.rdatatype.NSEC, dns.rdatatype.NSEC3]:
            continue
        rrsig = get_rrsig(resp, "authority", rrset.rdtype, rrset.name)
        if not rrsig:
            continue
        try:
            validate_rrset(rrset, rrsig, trusted_dnskeys)
            validated_any = True
        except Exception:
            continue
    
    return validated_any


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
            validate_rrset(dnskey_rrset, rrsig, dnskey_rrset)
            log("root", "verified DNSKEY")
            return dnskey_rrset
        except Exception:
            continue
    return None


def verify_ds(resp, parent_keys, child_zone):
    ds_rrset = get_rrset(resp, "authority", dns.rdatatype.DS, child_zone)
    if not ds_rrset:
        return None, NOT_SUPPORTED

    ds_rrsig = get_rrsig(resp, "authority", dns.rdatatype.DS, child_zone)
    if not ds_rrsig:
        return None, FAILED

    try:
        validate_rrset(ds_rrset, ds_rrsig, parent_keys)
        log("delegation", f"verified DS for {child_zone}")
        return ds_rrset, "ok"
    except Exception:
        return None, FAILED


def ksk_matches_ds(child_zone, dnskey_rrset, ds_rrset):
    for key in dnskey_rrset:
        if key.flags != 257:
            continue
        for ds in ds_rrset:
            alg_name = DIGEST_ALG.get(ds.digest_type)
            if not alg_name:
                continue
            try:
                calc = dns.dnssec.make_ds(child_zone, key, alg_name)
                if ds_tuple(calc) == ds_tuple(ds):
                    return True
            except Exception:
                continue
    return False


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
        validate_rrset(dnskey_rrset, rrsig, dnskey_rrset)
        log("zone", f"verified DNSKEY for {child_zone}")
        return dnskey_rrset
    except Exception:
        return None

def verify_trust_chain(domain):
    if not domain.endswith("."):
        domain += "."

    log("start", f"DNSSEC resolution for {domain}")

    servers = ROOT_SERVERS

    trusted_dnskeys = verify_root_dnskeys(servers)
    if not trusted_dnskeys:
        return None, FAILED

    while True:
        resp = query_any(servers, domain, dns.rdatatype.A)
        if not resp:
            return None, FAILED

        if resp.rcode() == dns.rcode.NXDOMAIN:
            if validate_nsec_nxdomain(resp, trusted_dnskeys):
                log("nxdomain", "verified NSEC/NSEC3 denial")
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
                    return verify_trust_chain(str(cname_rrset[0].target))
                except Exception:
                    return None, FAILED

        ns_rrset = get_rrset(resp, "authority", dns.rdatatype.NS)
        if not ns_rrset:
            return None, FAILED

        child_zone = ns_rrset.name

        ds_rrset, status = verify_ds(resp, trusted_dnskeys, child_zone)
        if status == NOT_SUPPORTED:
            log("delegation", f"no DS for {child_zone}, insecure")
            return None, NOT_SUPPORTED
        if status != "ok":
            return None, FAILED

        next_servers = get_glue_ips(resp)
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
