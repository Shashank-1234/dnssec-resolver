"""Deterministic, test-only ECDSA keys and DNS wire responses. Never real anchors."""
import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec

NOW = 1800000000
ROOT = dns.name.root
ZONE = dns.name.from_text('example.')
ROOT_IP = '192.0.2.1'
CHILD_IP = '192.0.2.2'
ALT_IP = '192.0.2.3'
TYPES = {'A': '192.0.2.80', 'AAAA': '2001:db8::80', 'MX': '10 mail.example.',
         'NS': 'ns.example.', 'TXT': '"fixture text"', 'CNAME': 'target.example.',
         'SOA': 'ns.example. hostmaster.example. 1 3600 600 86400 60'}


def rr(name, kind, *values):
    return dns.rrset.from_text(name, 60, 'IN', kind, *values)


def key(seed):
    private = ec.derive_private_key(seed, ec.SECP256R1())
    public = dns.dnssec.make_dnskey(private.public_key(), 'ECDSAP256SHA256', flags=257)
    return private, public


ROOT_PRIVATE, ROOT_KEY = key(1)
CHILD_PRIVATE, CHILD_KEY = key(2)
EVIL_PRIVATE, EVIL_KEY = key(3)
ROOT_KEYS = rr('.', 'DNSKEY', ROOT_KEY.to_text())
CHILD_KEYS = rr('example.', 'DNSKEY', CHILD_KEY.to_text())
DS = rr('example.', 'DS', dns.dnssec.make_ds(ZONE, CHILD_KEY, 'SHA256').to_text())
ANCHOR = dns.dnssec.make_ds(ROOT, ROOT_KEY, 'SHA256')
ANCHORS = [(ANCHOR.key_tag, ANCHOR.algorithm, ANCHOR.digest_type, ANCHOR.digest)]


def signed(data, private=CHILD_PRIVATE, public=CHILD_KEY, signer=ZONE,
           inception=NOW-3600, expiration=NOW+3600):
    sig = dns.dnssec.sign(data, private, signer, public, inception=inception,
                         expiration=expiration, deterministic=True)
    return [data, rr(str(data.name), 'RRSIG', sig.to_text())]


def response(query, answer=(), authority=(), additional=(), code=0, aa=False):
    result = dns.message.make_response(query)
    result.flags &= ~dns.flags.RA
    if aa:
        result.flags |= dns.flags.AA
    result.set_rcode(code)
    result.answer.extend(answer)
    result.authority.extend(authority)
    result.additional.extend(additional)
    return result


SECURITY_CASES = [
    ('signed', 'verified', 'signed'),
    ('unsigned_nsec', 'not_supported', 'unsigned'),
    ('unsigned_nsec3', 'not_supported', 'unsigned'),
    ('expired', 'failed', 'bogus'), ('future_signature', 'failed', 'bogus'),
    ('tampered_address', 'failed', 'bogus'), ('missing_answer_sig', 'failed', 'bogus'),
    ('ds_mismatch', 'failed', 'bogus'), ('untrusted_child_signer', 'failed', 'bogus'),
    ('untrusted_root_signer', 'failed', 'bogus'), ('tampered_ds', 'failed', 'bogus'),
    ('missing_ds_sig', 'failed', 'bogus'), ('stripped_ds', 'failed', 'bogus'),
    ('wrong_signer', 'failed', 'bogus'), ('cname', 'verified', 'signed_cname'),
    ('cname_tampered', 'failed', 'bogus'), ('cname_loop', 'failed', 'bogus'),
    ('nxdomain', 'nxdomain', 'denial'), ('irrelevant_nsec', 'failed', 'bogus'),
    ('missing_wildcard_proof', 'failed', 'bogus'),
    ('existing_name_denial', 'failed', 'bogus'),
    ('empty_nonterminal_denial', 'failed', 'bogus'),
    ('missing_soa_sig', 'failed', 'bogus'), ('tampered_nsec', 'failed', 'bogus'),
    ('nsec3_valid', 'nxdomain', 'denial'), ('nsec3_irrelevant', 'failed', 'bogus'),
    ('nsec3_optout', 'failed', 'bogus'),
    ('unsigned_nsec_with_ds', 'failed', 'bogus'),
    ('unsigned_nsec_without_ns', 'failed', 'bogus'),
    ('unsigned_nsec_with_soa', 'failed', 'bogus'),
    ('wildcard_without_proof', 'failed', 'bogus'),
    ('delegation_nsec_denial', 'failed', 'bogus'),
]


class World:
    """Transport replacement; crypto, DNS parsing and resolver control flow stay real."""
    def __init__(self, scenario='signed', fault=None):
        self.scenario, self.fault = scenario, fault
        self.calls = []
        self.wires = []
        self.injected = 0
        self.templates = {}
        # Signing is fixture preparation, outside all measured resolution times.
        for server in (ROOT_IP, ALT_IP, CHILD_IP):
            for name in ('.', 'example.', 'www.example.', 'www.a.example.', 'ns.example.', 'target.example.'):
                for kind in list(TYPES) + ['DNSKEY']:
                    if name == '.' and kind != 'DNSKEY':
                        continue
                    q = dns.message.make_query(name, kind, want_dnssec=True)
                    self.templates[(server, name, kind)] = self.build(q, server, name, kind)


    def udp(self, query, server, **kwargs):
        return self.exchange(query, server, 'udp')

    def tcp(self, query, server, **kwargs):
        return self.exchange(query, server, 'tcp')

    def exchange(self, query, server, transport):
        name, kind = str(query.question[0].name), dns.rdatatype.to_text(query.question[0].rdtype)
        self.calls.append((server, name, kind, transport))
        if server == ALT_IP and self.fault in ('timeout', 'unreachable', 'all_failed'):
            self.injected += 1
            if self.fault == 'timeout':
                raise dns.exception.Timeout
            raise OSError('simulated unreachable nameserver')
        if (self.fault == 'missing_glue' and server in (ROOT_IP, ALT_IP)
                and name != 'ns.example.' and kind != 'DNSKEY'):
            self.injected += 1
        if self.fault == 'all_failed':
            self.injected += 1
            raise dns.exception.Timeout
        if server == ALT_IP and self.fault == 'servfail':
            self.injected += 1
            return response(query, code=dns.rcode.SERVFAIL)
        if self.fault == 'truncated' and transport == 'udp':
            self.injected += 1
            result = response(query)
            result.flags |= dns.flags.TC
        else:
            result = self.templates[(server, name, kind)]
            result.id = query.id
        wire = result.to_wire()
        # Query IDs are normalized only in archived fixtures for reproducible bytes.
        self.wires.append((wire[:0] + b'\x00\x00' + wire[2:]).hex())
        return dns.message.from_wire(wire)

    def build(self, q, server, name, kind):
        case = self.scenario
        if server in (ROOT_IP, ALT_IP) and name == '.' and kind == 'DNSKEY':
            data = ROOT_KEYS
            opts = dict(private=ROOT_PRIVATE, public=ROOT_KEY, signer=ROOT)
            if case == 'untrusted_root_signer':
                data = rr('.', 'DNSKEY', ROOT_KEY.to_text(), EVIL_KEY.to_text())
                opts.update(private=EVIL_PRIVATE, public=EVIL_KEY)
            return response(q, signed(data, **opts), aa=True)
        if name == 'ns.example.' and kind == 'A' and self.fault == 'missing_glue':
            return response(q, [rr(name, 'A', CHILD_IP)], aa=True)
        if server in (ROOT_IP, ALT_IP):
            ns = rr('example.', 'NS', 'ns.example.')
            glue = [] if self.fault == 'missing_glue' else [rr('ns.example.', 'A', CHILD_IP)]
            if case.startswith('unsigned_') or case == 'stripped_ds':
                authority = [ns]
                if case.startswith('unsigned_nsec'):
                    bitmap = 'NS RRSIG NSEC'
                    if case.endswith('with_ds'): bitmap += ' DS'
                    if case.endswith('without_ns'): bitmap = 'RRSIG NSEC'
                    if case.endswith('with_soa'): bitmap += ' SOA'
                    if case == 'unsigned_nsec3':
                        h = dns.dnssec.nsec3_hash(ZONE, None, 0, 1)
                        proof = rr(h + '.','NSEC3', f'1 0 0 - {h} NS RRSIG')
                    else:
                        proof = rr('example.', 'NSEC', 'z. ' + bitmap)
                    authority += signed(proof, ROOT_PRIVATE, ROOT_KEY, ROOT)
                return response(q, authority=authority, additional=glue)
            ds = DS if case != 'ds_mismatch' else rr('example.', 'DS', dns.dnssec.make_ds(ZONE, EVIL_KEY, 'SHA256').to_text())
            authority = signed(ds, ROOT_PRIVATE, ROOT_KEY, ROOT)
            if case == 'tampered_ds': authority[0] = rr('example.', 'DS', dns.dnssec.make_ds(ZONE, EVIL_KEY, 'SHA256').to_text())
            if case == 'missing_ds_sig': authority = authority[:1]
            return response(q, authority=[ns] + authority, additional=glue)
        if kind == 'DNSKEY':
            data, private, public = CHILD_KEYS, CHILD_PRIVATE, CHILD_KEY
            if case == 'untrusted_child_signer':
                data = rr('example.', 'DNSKEY', CHILD_KEY.to_text(), EVIL_KEY.to_text())
                private, public = EVIL_PRIVATE, EVIL_KEY
            return response(q, signed(data, private, public), aa=True)
        if case in ('cname', 'cname_tampered', 'cname_loop') and name == 'www.example.':
            target = 'www.example.' if case == 'cname_loop' else 'target.example.'
            answer = signed(rr(name, 'CNAME', target))
            if case == 'cname_tampered': answer[0] = rr(name, 'CNAME', 'evil.example.')
            return response(q, answer, aa=True)
        negative = case in {x[0] for x in SECURITY_CASES if x[2] == 'denial'} or case in (
            'irrelevant_nsec', 'missing_wildcard_proof', 'existing_name_denial',
            'empty_nonterminal_denial', 'missing_soa_sig', 'tampered_nsec',
            'nsec3_irrelevant', 'nsec3_optout', 'delegation_nsec_denial')
        if negative:
            soa = signed(rr('example.', 'SOA', TYPES['SOA']))
            if case == 'missing_soa_sig': soa = soa[:1]
            # example -> a covers *.example; a -> z covers www.example.
            denial = signed(rr('example.', 'NSEC', 'a.example. SOA NS RRSIG NSEC'))
            denial += signed(rr('a.example.', 'NSEC', 'z.example. A RRSIG NSEC'))
            if case == 'irrelevant_nsec': denial = signed(rr('a.example.', 'NSEC', 'b.example. A RRSIG NSEC'))
            if case == 'missing_wildcard_proof': denial = denial[2:]
            if case == 'existing_name_denial': denial += signed(rr(name, 'NSEC', 'z.example. A RRSIG NSEC'))
            if case == 'empty_nonterminal_denial': denial = denial[:2] + signed(rr('a.example.', 'NSEC', f'x.{name} A RRSIG NSEC'))
            if case == 'tampered_nsec': denial[2] = rr('a.example.', 'NSEC', 'zz.example. A RRSIG NSEC')
            if case == 'delegation_nsec_denial': denial = denial[:2] + signed(rr('a.example.', 'NSEC', 'z.example. NS RRSIG NSEC'))
            if case.startswith('nsec3'):
                import base64
                h = dns.dnssec.nsec3_hash(ZONE, None, 0, 1)
                # Single-owner ring proves closest encloser, next closer, wildcard.
                flag = 1 if case == 'nsec3_optout' else 0
                if case == 'nsec3_irrelevant': h = dns.dnssec.nsec3_hash('other.example.', None, 0, 1)
                denial = signed(rr(h + '.example.', 'NSEC3', f'1 {flag} 0 - {h} SOA NS RRSIG DNSKEY NSEC3PARAM'))
            return response(q, authority=soa + denial, code=dns.rcode.NXDOMAIN, aa=True)
        data = rr(name, kind, TYPES[kind])
        opts = {}
        if case == 'expired': opts = dict(inception=NOW-7200, expiration=NOW-3600)
        if case == 'future_signature': opts = dict(inception=NOW+3600, expiration=NOW+7200)
        if case == 'wrong_signer': opts = dict(signer=dns.name.from_text('evil.'))
        answer = signed(data, **opts)
        if case == 'tampered_address': answer[0] = rr(name, 'A', '192.0.2.99')
        if case == 'missing_answer_sig': answer = answer[:1]
        if case == 'wildcard_without_proof':
            wildcard = signed(rr('*.example.', 'A', TYPES['A']))
            wildcard[0].name = dns.name.from_text(name)
            wildcard[1].name = dns.name.from_text(name)
            answer = wildcard
        return response(q, answer, aa=True)
