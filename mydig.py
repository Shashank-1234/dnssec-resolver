import sys
import time
import random
from datetime import datetime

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


def send_query(domain, rdtype, server_ip):
    query = dns.message.make_query(domain, rdtype)
    query.flags &= ~dns.flags.RD
    return dns.query.udp(query, server_ip, timeout=TIMEOUT)


def get_glue_ips(response):
    ips = []
    for rrset in response.additional:
        if rrset.rdtype == dns.rdatatype.A:
            ips.extend([rr.address for rr in rrset])
    return ips


def get_ns_names(response):
    names = []
    for rrset in response.authority:
        if rrset.rdtype == dns.rdatatype.NS:
            names.extend([str(rr.target) for rr in rrset])
    return names



# iterative DNS resolution: Root -> TLD -> Authoritative
def resolve(domain, record_type, _visited=None):

    domain = domain.rstrip('.') + '.'
    rdtype = dns.rdatatype.from_text(record_type) if isinstance(record_type, str) else record_type
    
    if _visited is None:
        _visited = set()
    
    start_time = time.time()
    msg_size = 0
    answers = []
    current = domain
    servers = ROOT_SERVERS[:]
    # random.shuffle(servers)
    
    while True:
        response = None
        
        for ip in servers:
            if (current, ip) in _visited:
                continue
            _visited.add((current, ip))
            
            try:
                response = send_query(current, rdtype, ip)
                msg_size = len(response.to_wire())

                break
            except (dns.exception.Timeout, OSError):
                continue
        
        if not response:
            raise Exception(f"All servers failed for {current}")
        
        if response.rcode() == dns.rcode.NXDOMAIN:
            if answers:
                return answers, int((time.time() - start_time) * 1000), msg_size
            raise Exception(f"NXDOMAIN: {current}")
        
        if response.rcode() != dns.rcode.NOERROR:
            raise Exception(f"DNS error: {dns.rcode.to_text(response.rcode())}")
        

        if response.answer:
            for rrset in response.answer:
                answers.append(rrset)

                if rrset.rdtype == dns.rdatatype.CNAME and rdtype != dns.rdatatype.CNAME:
                    current = str(rrset[0].target)
                    servers = ROOT_SERVERS
                    # random.shuffle(servers)
                    break
            else:
                return answers, int((time.time() - start_time) * 1000), msg_size
            continue
        
        if response.authority:
            glue = get_glue_ips(response)
            if glue:
                servers = glue
                continue
            
            # no glue, resolve
            for ns in get_ns_names(response):
                if ns == current:
                    continue
                try:
                    ans, i, j = resolve(ns, "A", _visited)
                    ips = []
                    for rrset in ans:
                        if rrset.rdtype == dns.rdatatype.A:
                            ips.extend([r.address for r in rrset])

                    if ips:
                        servers = ips
                        break
                except:
                    continue
            else:
                if any(rr.rdtype == dns.rdatatype.SOA for rr in response.authority):
                    return answers, int((time.time() - start_time) * 1000), msg_size
                raise Exception(f"Cannot resolve NS for {current}")
            continue
        
        raise Exception(f"Unexpected response")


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
