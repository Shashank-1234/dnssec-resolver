import unittest
from unittest.mock import patch
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset
import dnssec
import mydig
from experiments.deterministic import context
from experiments.live import compare, canonical, budget, BudgetExceeded
from tests.fixtures import World, rr, ROOT_IP, CHILD_IP


class ResolverRegressions(unittest.TestCase):
    def test_cname_and_nxdomain_are_not_partial_success(self):
        def transport(name, kind, server):
            query = dns.message.make_query(name, kind)
            result = dns.message.make_response(query)
            result.flags |= dns.flags.AA
            if name == 'alias.example.':
                result.answer.append(rr(name, 'CNAME', 'missing.example.'))
            else:
                result.set_rcode(dns.rcode.NXDOMAIN)
            return result
        with patch.object(mydig, 'send_query', transport):
            with self.assertRaises(mydig.NXDomain):
                mydig.resolve('alias.example.', 'A')

    def test_cname_loop_is_bounded(self):
        world = World('cname_loop')
        with context(world), self.assertRaises(mydig.ResolutionError):
            mydig.resolve('www.example.', 'A')
        self.assertLess(len(world.calls), 10)

    def test_out_of_bailiwick_glue_is_ignored(self):
        query = dns.message.make_query('www.example.', 'A')
        result = dns.message.make_response(query)
        result.authority.append(rr('example.', 'NS', 'ns.example.', 'ns.external.'))
        result.additional.extend([rr('ns.example.', 'A', CHILD_IP),
                                  rr('ns.external.', 'A', '192.0.2.99'),
                                  rr('unrelated.example.', 'A', '192.0.2.100')])
        self.assertEqual(mydig.get_glue_ips(result), [CHILD_IP])

    def test_root_bootstraps_nameservers_outside_child_zone(self):
        result = dns.message.make_response(dns.message.make_query('example.com.', 'A'))
        result.authority.append(rr('com.', 'NS', 'a.gtld-servers.net.'))
        result.additional.extend([rr('a.gtld-servers.net.', 'A', '192.0.2.10'),
                                  rr('unlisted.net.', 'A', '192.0.2.99')])
        self.assertEqual(mydig.get_glue_ips(result, dns.name.root), ['192.0.2.10'])

    def test_no_progress_referral_rejected(self):
        def transport(name, kind, server):
            result = dns.message.make_response(dns.message.make_query(name, kind))
            result.authority.append(rr('.', 'NS', 'ns.'))
            return result
        with patch.object(mydig, 'send_query', transport):
            with self.assertRaises(mydig.ResolutionError):
                mydig.resolve('www.example.', 'A')

    def test_wrong_owner_answer_rejected(self):
        def transport(name, kind, server):
            result = dns.message.make_response(dns.message.make_query(name, kind))
            result.answer.append(rr('unrelated.example.', 'A', '192.0.2.99'))
            return result
        with patch.object(mydig, 'send_query', transport):
            with self.assertRaises(mydig.ResolutionError):
                mydig.resolve('www.example.', 'A')

    def test_authoritative_nodata(self):
        def transport(name, kind, server):
            result = dns.message.make_response(dns.message.make_query(name, kind))
            result.flags |= dns.flags.AA
            result.authority.append(rr('example.', 'SOA', 'ns.example. hostmaster.example. 1 60 60 60 60'))
            return result
        with patch.object(mydig, 'send_query', transport):
            self.assertEqual(mydig.resolve('www.example.', 'AAAA')[0], [])

    def test_truncation_uses_tcp(self):
        world = World(fault='truncated')
        with context(world):
            answer, _, _ = mydig.resolve('www.example.', 'A')
        self.assertTrue(answer)
        self.assertTrue(any(r[3] == 'tcp' for r in world.calls))

    def test_ttl_and_order_not_exact_match_differences(self):
        first = dns.rrset.from_text('EXAMPLE.', 10, 'IN', 'A', '192.0.2.1', '192.0.2.2')
        second = dns.rrset.from_text('example.', 900, 'IN', 'A', '192.0.2.2', '192.0.2.1')
        self.assertEqual(canonical([first]), canonical([second]))

    def test_failures_do_not_agree(self):
        item = dict(status='error', records=[], structural=True, terminal_owner='example.')
        result = compare(item, [item])
        self.assertFalse(result['exact'])
        self.assertFalse(result['protocol_structural'])
        self.assertFalse(result['corroborated'])

    def test_cdn_disagreement_remains_indeterminate(self):
        custom = dict(status='NOERROR', records=[('example.', 'A', 'custom')],
                      structural=True, terminal_owner='example.')
        ref = dict(custom, records=[('example.', 'A', 'reference')])
        result = compare(custom, [ref])
        self.assertFalse(result['exact'])
        self.assertTrue(result['protocol_structural'])
        self.assertFalse(result['corroborated'])
        self.assertEqual(result['outcome'], 'indeterminate_or_disagreement')

    def test_positive_and_nodata_do_not_agree_in_structure(self):
        custom = dict(status='NOERROR', records=[], structural=True,
                      terminal_owner='example.', answer_kind='nodata')
        ref = dict(custom, records=[('example.', 'A', 'value')], answer_kind='positive')
        self.assertFalse(compare(custom,[ref])['protocol_structural'])

    def test_reference_rotation_corroboration(self):
        custom = dict(status='NOERROR', records=[('example.', 'A', 'one'),('example.', 'A','two')],
                      structural=True, terminal_owner='example.')
        refs=[dict(custom,records=[r]) for r in custom['records']]
        result = compare(custom,refs)
        self.assertFalse(result['exact'])
        self.assertTrue(result['corroborated'])

    def test_whole_resolution_budget(self):
        import time
        with self.assertRaises(BudgetExceeded), budget(.01):
            time.sleep(.1)


if __name__ == '__main__':
    unittest.main()
