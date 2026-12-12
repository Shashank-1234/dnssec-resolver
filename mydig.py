import sys
import time
from datetime import datetime

import dns.name
import dns.message
import dns.query
import dns.rdatatype
import dns.rcode
import dns.flags
import dns.exception

# root servers from IANA (https://www.iana.org/domains/root/servers)
ROOT_SERVERS = [
    "198.41.0.4",
    "199.9.14.201",
    "192.33.4.12",
    "199.7.91.13",
    "192.203.230.10",
    "192.5.5.241",
    "192.112.36.4",
    "198.97.190.53",
    "192.36.148.17",
    "192.58.128.30",
    "193.0.14.129",
    "199.7.83.42",
    "202.12.27.33",
]

TIMEOUT = 3.0


class ResolutionError(Exception):
    pass


class NXDomain(ResolutionError):
    pass


def send_query(domain, rdtype, server_ip):
    query = dns.message.make_query(domain, rdtype)
    query.flags &= ~dns.flags.RD
    response = dns.query.udp(query, server_ip, timeout=TIMEOUT)
    if response.flags & dns.flags.TC:
        response = dns.query.tcp(query, server_ip, timeout=TIMEOUT)
    return response


def get_ns_names(response):
    return [str(rr.target) for rrset in response.authority
            if rrset.rdtype == dns.rdatatype.NS for rr in rrset]


def get_glue_ips(response, parent_zone=None):
    # Glue must name an advertised NS and lie in the responding parent's zone.
    # In particular, root referrals may bootstrap .com via gtld-servers.net.
    referrals = [rrset for rrset in response.authority
                 if rrset.rdtype == dns.rdatatype.NS]
    names = {rr.target for rrset in referrals for rr in rrset
             if rr.target.is_subdomain(parent_zone if parent_zone is not None else rrset.name)}
    return [rr.address for rrset in response.additional
            if rrset.rdtype == dns.rdatatype.A and rrset.name in names
            for rr in rrset]


# No cache: every resolution starts at a root. The shared visit set also bounds
# missing-glue recursion. Include qtype so NS address lookups do not collide.
def resolve(domain, record_type, _visited=None):
    domain = dns.name.from_text(domain).to_text()
    rdtype = dns.rdatatype.from_text(record_type) if isinstance(record_type, str) else record_type
    visited = set() if _visited is None else _visited
    start = time.perf_counter()
    answers, current, servers = [], domain, ROOT_SERVERS[:]
    aliases = set()
    zone = dns.name.root
    msg_size = 0
    for _ in range(128):
        response = None
        for ip in servers:
            token = (current, rdtype, ip)
            if token in visited:
                continue
            visited.add(token)
            try:
                candidate = send_query(current, rdtype, ip)
                if candidate.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                    continue
                response = candidate
                break
            except (dns.exception.DNSException, OSError):
                continue
        if response is None:
            raise ResolutionError(f"All servers failed for {current}")
        msg_size = len(response.to_wire())
        if response.rcode() == dns.rcode.NXDOMAIN:
            if not response.flags & dns.flags.AA:
                raise ResolutionError("Non-authoritative NXDOMAIN")
            raise NXDomain(current)
        qname = dns.name.from_text(current)
        terminal = next((rr for rr in response.answer
                         if rr.name == qname and rr.rdtype == rdtype), None)
        if terminal is not None and response.flags & dns.flags.AA:
            answers.append(terminal)
            return answers, (time.perf_counter() - start) * 1000, msg_size
        cname = next((rr for rr in response.answer
                      if rr.name == qname and rr.rdtype == dns.rdatatype.CNAME), None)
        if cname is not None and response.flags & dns.flags.AA:
            if current in aliases:
                raise ResolutionError("CNAME loop")
            aliases.add(current)
            answers.append(cname)
            current = str(cname[0].target)
            servers, zone = ROOT_SERVERS[:], dns.name.root
            continue
        if response.flags & dns.flags.AA and any(
                rr.rdtype == dns.rdatatype.SOA and qname.is_subdomain(rr.name)
                for rr in response.authority):
            return answers, (time.perf_counter() - start) * 1000, msg_size
        referral = next((rr for rr in response.authority
                         if rr.rdtype == dns.rdatatype.NS
                         and qname.is_subdomain(rr.name)
                         and rr.name.is_subdomain(zone) and rr.name != zone), None)
        if referral is None:
            raise ResolutionError("No progressing referral or authoritative answer")
        servers = get_glue_ips(response, zone)
        zone = referral.name
        if not servers:
            for ns in referral:
                try:
                    resolved, _, _ = resolve(str(ns.target), "A", visited)
                    servers.extend(r.address for rr in resolved
                                   if rr.rdtype == dns.rdatatype.A for r in rr)
                except (ResolutionError, dns.exception.DNSException, OSError):
                    continue
        if not servers:
            raise ResolutionError(f"Cannot resolve NS for {current}")
    raise ResolutionError("Resolution hop limit exceeded")


def print_results(domain, record_type, answers, elapsed_ms, msg_size):
    print(f"QUESTION SECTION: {domain.rstrip('.')}. IN {record_type}")
    print("\nANSWER SECTION:")
    for rrset in answers:
        for rr in rrset:
            if rrset.rdtype == dns.rdatatype.A:
                print(f"{rrset.name} IN A {rr.address}")

            elif rrset.rdtype == dns.rdatatype.NS:
                print(f"{rrset.name} IN NS {rr.target}")
            elif rrset.rdtype == dns.rdatatype.MX:
                print(f"{rrset.name} IN MX {rr.preference} {rr.exchange}")
            elif rrset.rdtype == dns.rdatatype.CNAME:
                print(f"{rrset.name} IN CNAME {rr.target}")

            else:
                print(f"{rrset.name} IN {dns.rdatatype.to_text(rrset.rdtype)} {rr}")
    
    print(f"\nQuery time: {elapsed_ms} msec")
    print(f"WHEN: {datetime.now().strftime('%a %b %d %H:%M:%S %Y')}")
    print(f"MSG SIZE rcvd: {msg_size}")


def main():
    if len(sys.argv) != 3:
        print("Usage: python mydig.py <domain> <type>")
        sys.exit(1)
    
    domain = sys.argv[1]
    record_type = sys.argv[2].upper()
    
    try:
        answers, elapsed_ms, msg_size = resolve(domain, record_type)
        print_results(domain, record_type, answers, elapsed_ms, msg_size)


    except Exception as e:
        print(f"Error: {e}")


if __name__ == "__main__":
    main()
