"""Collector contract tests; runnable without a Qt installation."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from types import SimpleNamespace

PATH = Path(__file__).resolve().parents[1] / 'collector.py'
spec = importlib.util.spec_from_file_location('network_state_collector_under_test', PATH)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)


class MockRunner:
    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        assert kwargs['check'] is False and kwargs['capture_output'] and kwargs['text']
        assert kwargs['timeout'] > 0
        result = self.mapping.get(tuple(argv[1:]), [])
        if isinstance(result, tuple):
            code, output = result
            return SimpleNamespace(returncode=code, stdout='' if code else json.dumps(output), stderr=output if code else '')
        return SimpleNamespace(returncode=0, stdout=json.dumps(result), stderr='')


class CollectorTests(unittest.TestCase):
    def test_six_views_and_read_only_argv(self):
        for name, queries in module.QUERIES.items():
            for query in queries:
                self.assertEqual(query[0], '-j', (name, query))
                self.assertNotIn('set', query)
                self.assertNotIn('add', query)
                self.assertNotIn('del', query)
                self.assertNotIn('exec', query)
        self.assertEqual(len(module.QUERIES), 6)

    def test_interfaces_and_topology_preserve_kernel_linkinfo(self):
        link = {'ifname':'vlan25', 'ifindex':25, 'flags':['UP'], 'operstate':'DOWN',
                'link':'eth0', 'master':'br0', 'mtu':1500,
                'linkinfo':{'info_kind':'vlan','info_data':{'id':25,'protocol':'802.1Q'}}}
        for view in ('interfaces','topology'):
            runner = MockRunner({module.QUERIES[view][0]:[link]})
            snap = module.acquire(view, runner=runner, which=lambda _: '/usr/sbin/ip')
            self.assertEqual(snap.state, 'Collected')
            self.assertEqual(snap.records[0]['kind'], 'vlan')
            self.assertEqual(snap.records[0]['_raw']['linkinfo']['info_data']['id'], 25)
            self.assertEqual(snap.records[0]['_filter_values'], ['vlan'])
            if view == 'topology':
                self.assertIn('Member of br0', snap.records[0]['relationship'])
                self.assertIn('VLAN 25', snap.records[0]['relationship'])
            else:
                self.assertEqual(snap.records[0]['admin_state'], 'UP')
                self.assertEqual(snap.records[0]['oper_state'], 'DOWN')

    def test_addresses_multiple_ipv4_ipv6(self):
        fixture = [{'ifname':'eth0','ifindex':2,'addr_info':[
            {'family':'inet','local':'192.0.2.3','prefixlen':24,'scope':'global'},
            {'family':'inet6','local':'2001:db8::1','prefixlen':64,'flags':['temporary'],
             'preferred_life_time':300, 'valid_life_time':3600}]}]
        snap = module.acquire('addresses', runner=MockRunner({module.QUERIES['addresses'][0]:fixture}),which=lambda _:'ip')
        self.assertEqual([r['family'] for r in snap.records], ['IPv4','IPv6'])
        self.assertEqual(snap.records[1]['_raw']['preferred_life_time'], 300)

    def test_routes_keep_tables_multipath_duplicates(self):
        route4 = [{'dst':'default', 'table':'main', 'metric':100, 'gateway':'192.0.2.1'},
                  {'dst':'default','table':42,'metric':200, 'nexthops':[{'gateway':'192.0.2.4','weight':2}]}]
        route6 = [{'dst':'2001:db8::/64', 'type':'local', 'table':'local'}]
        runner = MockRunner({module.QUERIES['routes'][0]:route4, module.QUERIES['routes'][1]:route6})
        snap = module.acquire('routes',runner=runner,which=lambda _:'ip')
        self.assertEqual(snap.state,'Collected')
        self.assertEqual(len(snap.records),3)
        self.assertEqual(snap.records[1]['_raw']['nexthops'][0]['weight'],2)
        self.assertEqual(snap.records[2]['family'],'IPv6')

    def test_rules_numeric_priority(self):
        runner=MockRunner({module.QUERIES['rules'][0]:[{'priority':32766,'table':'main'}, {'priority':100,'table':42}],
                           module.QUERIES['rules'][1]:[{'priority':5, 'table':'local', 'fwmark':'0x1'}]})
        snap=module.acquire('rules',runner=runner,which=lambda _:'ip')
        self.assertEqual([r['priority'] for r in snap.records], [5,100,32766])
        self.assertEqual(snap.records[0]['_raw']['fwmark'],'0x1')

    def test_neighbours_all_states(self):
        runner=MockRunner({module.QUERIES['neighbours'][0]:[{'dst':'192.0.2.9','state':['FAILED','STALE'],'dev':'eth0'}],
                           module.QUERIES['neighbours'][1]:[{'dst':'fe80::1','state':['REACHABLE'],'dev':'eth0'}]})
        snap=module.acquire('neighbours',runner=runner,which=lambda _:'ip')
        self.assertEqual(len(snap.records),2)
        self.assertEqual(snap.records[0]['_filter_values'], ['FAILED','STALE'])
        self.assertEqual(snap.records[1]['family'],'IPv6')

    def test_missing_ip(self):
        with patch.object(module.os.path, 'isfile', return_value=False):
            snap=module.acquire('interfaces',which=lambda _:None)
        self.assertEqual(snap.state,'Unavailable')
        self.assertFalse(snap.records)

    def test_partial_failure_retains_only_success(self):
        mapping={module.QUERIES['routes'][0]:[{'dst':'198.51.100.0/24'}],
                 module.QUERIES['routes'][1]:(1,'RTNETLINK answers: Operation not permitted')}
        snap=module.acquire('routes',runner=MockRunner(mapping),which=lambda _:'ip')
        self.assertEqual(snap.state,'Partial')
        self.assertEqual(len(snap.records),1)
        self.assertTrue(snap.errors)

    def test_all_failed_is_not_empty_and_stale_not_accepted(self):
        failures={query:(1,'Operation not permitted') for query in module.QUERIES['routes']}
        snap=module.acquire('routes',runner=MockRunner(failures),which=lambda _:'ip')
        self.assertEqual(snap.state,'Restricted')
        self.assertEqual(snap.records, [])

    def test_malformed_json_is_error(self):
        runner=MockRunner({module.QUERIES['interfaces'][0]:{'bad':'object instead of list'}})
        snap=module.acquire('interfaces',runner=runner,which=lambda _:'ip')
        self.assertEqual(snap.state,'Error')
        self.assertIn('JSON',snap.errors[0])

    def test_ip_sort(self):
        things=['2001:db8::1','192.0.2.5','192.0.2.1','default']
        self.assertEqual(sorted(things,key=module.address_sort_key),['default','192.0.2.1','192.0.2.5','2001:db8::1'])


class CorrectiveTests(unittest.TestCase):
    def _acquire(self, view, mapping):
        return module.acquire(view, runner=MockRunner(mapping), which=lambda _: '/usr/sbin/ip')

    def test_malformed_link_keeps_valid_sibling(self):
        query = module.QUERIES['interfaces'][0]
        snap = self._acquire('interfaces', {query: [
            {'ifname':'eth0','ifindex':2,'flags':['UP']}, {'ifindex':3},
        ]})
        self.assertEqual(snap.state,'Partial')
        self.assertEqual([r['interface'] for r in snap.records], ['eth0'])
        self.assertIn('item 2', snap.errors[0])

    def test_empty_route_is_not_default_route(self):
        query = module.QUERIES['routes'][0]
        snap = self._acquire('routes', {query: [{}, {'dst':'default','dev':'eth0'}]})
        self.assertEqual(snap.state,'Partial')
        self.assertEqual(len(snap.records),1)
        self.assertEqual(snap.records[0]['destination'],'default')

    def test_missing_flags_do_not_assert_down(self):
        query = module.QUERIES['interfaces'][0]
        snap = self._acquire('interfaces', {query: [
            {'ifname':'mystery0','ifindex':23}, {'ifname':'down0','ifindex':24,'flags':[]},
        ]})
        self.assertEqual(snap.records[0]['admin_state'],'Not reported')
        self.assertEqual(snap.records[1]['admin_state'],'DOWN')
        self.assertEqual(snap.state,'Collected')

    def test_invalid_single_address_does_not_discard_other_addresses(self):
        query = module.QUERIES['addresses'][0]
        snap = self._acquire('addresses', {query: [
            {'ifname':'eth0','addr_info':[{'family':'inet','local':'192.0.2.3','prefixlen':24},
                                         {'family':'inet','local':'999.2.2.2','prefixlen':24},
                                         {'family':'inet6','local':'2001:db8::2','prefixlen':64}]},
        ]})
        self.assertEqual(snap.state,'Partial')
        self.assertEqual(len(snap.records),2)
        self.assertIn('address 2',snap.errors[0])
        self.assertEqual([r['family'] for r in snap.records],['IPv4','IPv6'])

    def test_unsupported_family_and_out_of_range_prefix_are_partial(self):
        query = module.QUERIES['addresses'][0]
        snap = self._acquire('addresses', {query: [
            {'ifname':'eth0','addr_info':[{'family':'inet','local':'192.0.2.3','prefixlen':33},
                                         {'family':'bad','local':'192.0.2.4','prefixlen':24}]},
        ]})
        self.assertEqual(snap.state,'Partial')
        self.assertEqual(snap.records,[])
        self.assertEqual(len(snap.errors),2)

    def test_proxy_entries_are_a_separate_readonly_query(self):
        queries=module.QUERIES['neighbours']
        self.assertEqual(len(queries),4)
        snap=self._acquire('neighbours', {queries[2]:[{'dst':'192.0.2.4','dev':'eth0'}],
                                                queries[3]:[{'dst':'2001:db8::4','dev':'eth0'}]})
        self.assertEqual(snap.state,'Collected')
        self.assertEqual(len(snap.records),2)
        self.assertTrue(all('proxy (query)' in r['flags'] for r in snap.records))
        self.assertTrue(all('show proxy' in r['_query'] for r in snap.records))
        self.assertEqual(snap.successful_queries, 4)

    def test_restricted_proxy_does_not_claim_complete_neighbours(self):
        queries=module.QUERIES['neighbours']
        snap=self._acquire('neighbours', {queries[0]:[{'dst':'192.0.2.9','dev':'eth0'}],
                                                queries[2]:(1,'Operation not permitted')})
        self.assertEqual(snap.state,'Partial')
        self.assertEqual(len(snap.records),1)

    def test_link_index_is_reported_without_false_peer_parent_claim(self):
        query=module.QUERIES['topology'][0]
        snap=self._acquire('topology', {query:[
            {'ifname':'eth0','ifindex':2},
            {'ifname':'veth0','ifindex':3,'link_index':2},
            {'ifname':'mystery0','ifindex':4,'link_index':999},
            {'ifname':'veth1','ifindex':5,'link_index':2,'link_netnsid':1},
        ]})
        self.assertEqual(snap.state,'Collected')
        self.assertIn('eth0',snap.records[1]['relationship'])
        self.assertIn('relation unverified',snap.records[1]['parent'])
        self.assertIn('unresolved',snap.records[2]['relationship'])
        self.assertIn('namespace ID 1',snap.records[3]['relationship'])
        self.assertNotIn('Linked to',snap.records[3]['relationship'])

    def test_link_netnsid_is_validated_and_truthful_in_both_topology_paths(self):
        query = module.QUERIES['topology'][0]
        links = [
            {'ifname': 'eth0', 'ifindex': 2},
            {'ifname': 'veth0', 'ifindex': 3, 'link_index': 7, 'link_netnsid': 0},
            {'ifname': 'veth1', 'ifindex': 4, 'link_index': 8, 'link_netnsid': 3},
            {'ifname': 'veth2', 'ifindex': 5, 'link_index': 9, 'link_netnsid': -1},
            {'ifname': 'veth3', 'ifindex': 6, 'link_netnsid': 0},
            {'ifname': 'veth4', 'ifindex': 7, 'link_netnsid': 3},
            {'ifname': 'veth5', 'ifindex': 8, 'link_netnsid': -1},
            {'ifname': 'none0', 'ifindex': 9},
        ]
        snap = self._acquire('topology', {query: links})
        self.assertEqual(snap.state, 'Collected')
        self.assertEqual(len(snap.records), len(links))
        rows = {r['interface']: r for r in snap.records}
        for name, number in (('veth0', 0), ('veth1', 3), ('veth3', 0), ('veth4', 3)):
            self.assertIn(f'namespace ID {number}', rows[name]['relationship'])
        for name in ('veth2', 'veth5'):
            self.assertIn('namespace unknown', rows[name]['relationship'])
            self.assertIn('reported link_netnsid -1', rows[name]['relationship'])
            self.assertNotIn('namespace ID -1', rows[name]['relationship'])
        self.assertEqual(rows['none0']['relationship'], 'Not reported')
        self.assertEqual(rows['veth2']['_raw']['link_netnsid'], -1)
        self.assertNotIn('link_netnsid', rows['none0']['_raw'])

    def test_invalid_link_netnsid_is_partial_and_preserves_valid_siblings(self):
        query = module.QUERIES['topology'][0]
        invalid = ({'strange': 'object'}, [1], '3', 2.5, True, False, None)
        for branch in ('index', 'without_index'):
            with self.subTest(branch=branch):
                links = [{'ifname': 'good0', 'ifindex': 1, 'link_netnsid': 0}]
                for i, value in enumerate(invalid):
                    link = {'ifname': f'bad{i}', 'ifindex': i + 10,
                            'link_netnsid': value}
                    if branch == 'index':
                        link['link_index'] = i + 20
                    links.append(link)
                links.append({'ifname': 'good1', 'ifindex': 2,
                              'link_index': 11, 'link_netnsid': -1})
                snap = self._acquire('topology', {query: links})
                self.assertEqual(snap.state, 'Partial')
                self.assertEqual([r['interface'] for r in snap.records],
                                 ['good0', 'good1'])
                self.assertEqual(len(snap.errors), len(invalid))
                self.assertTrue(all('invalid link_netnsid' in e for e in snap.errors))
                self.assertIn('namespace ID 0', snap.records[0]['relationship'])
                self.assertIn('namespace unknown', snap.records[1]['relationship'])

    def test_link_netnsid_namespace_is_appended_when_parent_is_reported(self):
        query = module.QUERIES['topology'][0]
        links = [{'ifname': 'peer0', 'ifindex': 6, 'link': 'eth0',
                  'link_index': 20, 'link_netnsid': 5},
                 {'ifname': 'peer1', 'ifindex': 7, 'link': 'eth0',
                  'link_netnsid': -2}]
        snap = self._acquire('topology', {query: links})
        self.assertEqual(snap.state, 'Collected')
        self.assertIn('Linked to eth0', snap.records[0]['relationship'])
        self.assertIn('Peer namespace ID 5', snap.records[0]['relationship'])
        self.assertIn('Peer namespace unknown (reported link_netnsid -2)',
                      snap.records[1]['relationship'])

    def test_reported_and_implicit_values_are_distinguished(self):
        query=module.QUERIES['rules'][0]
        snap=self._acquire('rules',{query:[{'priority':100,'table':'main'}]})
        self.assertEqual(snap.records[0]['action'],'lookup (implicit)')
        self.assertIn('not reported', ' '.join(snap.records[0]['_notes']))
        self.assertEqual(snap.records[0]['source'],'all (implicit)')

    def test_timestamp_is_completed_after_commands(self):
        query=module.QUERIES['interfaces'][0]
        snap=self._acquire('interfaces',{query:[{'ifname':'eth0','ifindex':2}]})
        self.assertTrue(snap.started_at)
        self.assertTrue(snap.timestamp)
        self.assertLessEqual(snap.started_at,snap.timestamp)
        self.assertEqual(snap.records[0]['_acquired'],snap.timestamp)
        self.assertEqual(snap.records[0]['_started'],snap.started_at)

    def test_non_object_element_does_not_poison_whole_json_array(self):
        query=module.QUERIES['interfaces'][0]
        snap=self._acquire('interfaces',{query:[{'ifname':'lo','ifindex':1},42]})
        self.assertEqual(snap.state,'Partial')
        self.assertEqual(len(snap.records),1)

    def test_kind_fallback_disclosed(self):
        query=module.QUERIES['interfaces'][0]
        snap=self._acquire('interfaces',{query:[{'ifname':'lo','ifindex':1,'link_type':'loopback'}]})
        self.assertEqual(snap.records[0]['kind'],'loopback')
        self.assertTrue(any('link-layer type' in note for note in snap.records[0]['_notes']))

    def test_failed_collection_does_not_reuse_previous_snapshot(self):
        query=module.QUERIES['interfaces'][0]
        success=self._acquire('interfaces',{query:[{'ifname':'lo','ifindex':1}]})
        failed=self._acquire('interfaces',{query:(1,'Operation not permitted')})
        self.assertEqual(success.state,'Collected')
        self.assertEqual(failed.state,'Restricted')
        self.assertEqual(failed.records,[])
        self.assertIsNot(success,failed)

    def test_family_aware_default_sort(self):
        rows=[('default','IPv6'),('default','IPv4'),('192.0.2.1','IPv4')]
        ordered=sorted(rows,key=lambda a:module.address_sort_key(a[0],a[1]))
        self.assertEqual(ordered,[('default','IPv4'),('default','IPv6'),('192.0.2.1','IPv4')])


class IndependentFixTests(unittest.TestCase):
    """Target the independent 0.0.2 audit defects and cancellation contract."""

    def collect(self, view, payloads):
        return module.acquire(view, runner=MockRunner(payloads), which=lambda _: '/usr/bin/ip')

    def test_no_default_route_from_missing_dst_even_with_gateway(self):
        queries = module.QUERIES['routes']
        snap = self.collect('routes', {queries[0]: [
            {'table': 'main'}, {'type': 'unicast'}, {'type': 'blackhole', 'table': '123'},
            {'dst': 'default', 'type': 'blackhole'},
            {'gateway': '192.0.2.1', 'table': 'main'},
        ]})
        self.assertEqual(snap.state, 'Partial')
        self.assertEqual(len(snap.records), 1)
        self.assertEqual(snap.records[0]['type'], 'blackhole')
        self.assertEqual(snap.records[0]['destination'], 'default')
        self.assertEqual(len(snap.errors), 4)

    def test_rule_without_priority_requires_action_and_selector(self):
        q = module.QUERIES['rules'][0]
        snap = self.collect('rules', {q: [
            {'table': 'main'}, {'action':'lookup','table':'main'}, {'priority': 3},
            {'priority': 100, 'table': 'main'},
            {'action': 'lookup', 'src': '192.0.2.0/24', 'table': 200},
        ]})
        self.assertEqual(snap.state, 'Partial')
        self.assertEqual(len(snap.records), 2)
        self.assertEqual(len(snap.errors), 3)
        self.assertEqual(snap.records[-1]['priority'], 'Not reported')
        self.assertTrue(any('Priority was not reported' in n for n in snap.records[-1]['_notes']))

    def test_invalid_gateway_prefsrc_nested_gateway_are_partial(self):
        q = module.QUERIES['routes'][0]
        snap = self.collect('routes', {q: [
            {'dst':'default','dev':'eth0','gateway':'invalid-ip'},
            {'dst':'192.0.2.0/24','prefsrc':'999.999.1.1'},
            {'dst':'198.51.100.0/24','nexthops':[{'gateway':'broken'}]},
            {'dst':'203.0.113.0/24','gateway':'192.0.2.1'},
        ]})
        self.assertEqual(snap.state, 'Partial')
        self.assertEqual(len(snap.records), 1)
        self.assertIn('invalid gateway', snap.errors[0])
        self.assertIn('invalid prefsrc', snap.errors[1])
        self.assertIn('nexthops item 1', snap.errors[2])

    def test_valid_ipv4_route_with_ipv6_via_kept(self):
        q = module.QUERIES['routes'][0]
        snap = self.collect('routes', {q: [
            {'dst':'default','via':{'family':'inet6','host':'2001:db8::1'},'dev':'eth0'}
        ]})
        self.assertEqual(snap.state, 'Collected')
        self.assertEqual(len(snap.records), 1)
        self.assertIn('via', ' '.join(snap.records[0]['_notes']))

    def test_bad_via_family_partial(self):
        q = module.QUERIES['routes'][0]
        snap = self.collect('routes', {q: [
            {'dst':'default','via':{'family':'inet6','host':'192.0.2.1'}}
        ]})
        self.assertEqual(snap.state, 'Partial')
        self.assertFalse(snap.records)

    def test_optional_address_invalid_does_not_discard_valid_sibling(self):
        q = module.QUERIES['addresses'][0]
        snap = self.collect('addresses', {q: [{ 'ifname':'eth0','addr_info':[
            {'family':'inet','local':'192.0.2.8','prefixlen':24,'broadcast':'not-an-address'},
            {'family':'inet','local':'192.0.2.9','prefixlen':24,'broadcast':'192.0.2.255'},
        ]}]})
        self.assertEqual(snap.state, 'Partial')
        self.assertEqual(len(snap.records), 1)

    def test_successful_stderr_is_reported_as_partial(self):
        q = module.QUERIES['interfaces'][0]
        class WarningRunner:
            def __call__(self, argv, **kwargs):
                return SimpleNamespace(returncode=0,
                    stdout=json.dumps([{'ifname':'lo','ifindex':1}]),
                    stderr='warning: incomplete link attributes')
        snap = module.acquire('interfaces', runner=WarningRunner(), which=lambda _: '/usr/bin/ip')
        self.assertEqual(snap.state, 'Partial')
        self.assertEqual(len(snap.records), 1)
        self.assertIn('warning: incomplete', snap.errors[0])
        self.assertEqual(snap.successful_queries, 1)

    def test_cancel_before_first_query_no_run(self):
        import threading
        evt = threading.Event()
        evt.set()
        runner = MockRunner({})
        snap = module.acquire('interfaces', runner=runner, which=lambda _: '/usr/bin/ip',cancel_event=evt)
        self.assertEqual(snap.state, 'Cancelled')
        self.assertEqual(snap.records, [])
        self.assertEqual(runner.calls, [])

    def test_cancel_running_ip_child_promptly(self):
        import threading
        import sys
        import time
        event = threading.Event()
        def cancel():
            time.sleep(0.20)
            event.set()
        signal = threading.Thread(target=cancel)
        signal.start()
        started = time.monotonic()
        with self.assertRaises(module.AcquisitionCancelled):
            module._run_cancellable([sys.executable,'-c','import time; time.sleep(5)'], event, timeout=10)
        elapsed = time.monotonic() - started
        signal.join()
        self.assertLess(elapsed, 2.0, f'cancellation unexpectedly delayed {elapsed:.1f}s')

    def test_cancellable_process_collects_stdout_and_stderr(self):
        import threading
        import sys
        res = module._run_cancellable(
            [sys.executable,'-c','import sys; print("ok"); print("warn", file=sys.stderr)'],
            threading.Event(), timeout=5)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), 'ok')
        self.assertEqual(res.stderr.strip(), 'warn')


class Release005RegressionTests(unittest.TestCase):
    """A malformed peer/lladdr cannot be presented as a kernel-reported fact."""

    def collect(self, view, payload):
        return module.acquire(view, runner=MockRunner({module.QUERIES[view][0]: payload}),
                              which=lambda _: '/usr/bin/ip')

    def test_peer_only_address_rejected_but_valid_siblings_preserved(self):
        snap = self.collect('addresses', [{'ifname': 'ptp0', 'addr_info': [
            {'family': 'inet', 'peer': '192.0.2.99', 'prefixlen': 32},
            {'family': 'inet', 'local': '192.0.2.1', 'peer': '192.0.2.99', 'prefixlen': 32},
            {'family': 'inet6', 'local': '2001:db8::1', 'prefixlen': 64},
        ]}])
        self.assertEqual(snap.state, 'Partial')
        self.assertEqual(len(snap.records), 2)
        self.assertEqual(snap.records[0]['address'], '192.0.2.1')
        self.assertEqual(snap.records[0]['_raw']['peer'], '192.0.2.99')
        self.assertTrue(any('address 1' in error and 'local interface address' in error for error in snap.errors))

    def test_address_field_is_not_a_safe_fallback_to_local(self):
        snap = self.collect('addresses', [{'ifname': 'ptp0', 'addr_info': [
            {'family': 'inet', 'local': '', 'address': '192.0.2.1', 'peer': '192.0.2.99', 'prefixlen': 32},
            {'family': 'inet', 'address': '192.0.2.2', 'peer': '192.0.2.99', 'prefixlen': 32},
        ]}])
        self.assertEqual(snap.state, 'Partial')
        self.assertEqual(snap.records, [])
        self.assertEqual(len(snap.errors), 2)

    def test_malformed_neighbour_link_address_rejected_valid_siblings_kept(self):
        snap = self.collect('neighbours', [
            {'dst':'192.0.2.4', 'dev':'eth0', 'lladdr':{'unexpected':'object'}},
            {'dst':'192.0.2.5', 'dev':'eth0', 'lladdr':['aa:bb']},
            {'dst':'192.0.2.6', 'dev':'eth0', 'lladdr':'aa:bb:cc:dd:ee:ff'},
            {'dst':'192.0.2.7', 'dev':'eth0', 'state':['FAILED']},
        ])
        self.assertEqual(snap.state, 'Partial')
        self.assertEqual(len(snap.records), 2)
        self.assertEqual(snap.records[0]['link_address'], 'aa:bb:cc:dd:ee:ff')
        self.assertEqual(snap.records[1]['link_address'], '')
        self.assertEqual(len(snap.errors), 2)
        self.assertTrue(all('link address' in error for error in snap.errors))

    def test_empty_neighbour_link_address_is_not_a_valid_report(self):
        snap = self.collect('neighbours', [
            {'dst':'192.0.2.4', 'dev':'eth0', 'lladdr':''},
            {'dst':'192.0.2.5', 'dev':'eth0', 'lladdr':None},
        ])
        self.assertEqual(snap.state, 'Partial')
        self.assertEqual(len(snap.records), 1)
        self.assertEqual(snap.records[0]['link_address'], '')


class UpstreamViaHostRegressionTests(unittest.TestCase):
    """RTA_VIA fixtures follow iproute2's JSON keys: family + host, not addr."""

    def _collect(self, v4=(), v6=()):
        queries = module.QUERIES['routes']
        return module.acquire('routes', runner=MockRunner({
            queries[0]: list(v4), queries[1]: list(v6),
        }), which=lambda _: '/usr/sbin/ip')

    def test_ipv6_route_over_ipv4_gateway(self):
        reported = {'dst':'2001:db8:1::/64','dev':'eth0',
                    'via':{'family':'inet','host':'192.0.2.1'}}
        snapshot = self._collect(v6=[reported])
        self.assertEqual(snapshot.state, 'Collected', snapshot.errors)
        self.assertEqual(len(snapshot.records), 1)
        record = snapshot.records[0]
        self.assertEqual(record['gateway'], '192.0.2.1')
        self.assertEqual(record['family'], 'IPv6')
        self.assertEqual(record['_raw']['via'], reported['via'])
        self.assertTrue(any('via.host' in note for note in record['_notes']))

    def test_ipv4_route_over_ipv6_gateway(self):
        snapshot = self._collect(v4=[{'dst':'198.51.100.0/24',
                        'via':{'family':'inet6','host':'2001:db8::1'}}])
        self.assertEqual(snapshot.state, 'Collected', snapshot.errors)
        self.assertEqual(snapshot.records[0]['gateway'], '2001:db8::1')

    def test_multipath_gateway_summary_includes_via_host(self):
        hops = [{'via':{'family':'inet','host':'192.0.2.1'}, 'weight':1},
                {'gateway':'2001:db8::2', 'weight':2},
                {'via':{'family':'inet','host':'192.0.2.3'}, 'weight':3}]
        snapshot = self._collect(v6=[{'dst':'2001:db8:42::/64', 'nexthops':hops}])
        self.assertEqual(snapshot.state, 'Collected', snapshot.errors)
        self.assertEqual(snapshot.records[0]['gateway'], '192.0.2.1, 2001:db8::2, 192.0.2.3')
        self.assertEqual(snapshot.records[0]['_raw']['nexthops'], hops)

    def test_bad_via_family_and_host_reject_only_bad_siblings(self):
        entries = [
            {'dst':'2001:db8::/64', 'via':{'family':'inet','host':'192.0.2.1'}},
            {'dst':'2001:db8:2::/64', 'via':{'family':'inet','host':'2001:db8::1'}},
            {'dst':'2001:db8:3::/64', 'via':{'family':'unexpected','host':'192.0.2.1'}},
            {'dst':'2001:db8:4::/64', 'via':{'family':'inet','host':'not an IP'}},
            {'dst':'2001:db8:5::/64', 'via':{'family':'inet','addr':'192.0.2.1'}},
            {'dst':'2001:db8:6::/64', 'via':{'family':'inet','host':'192.0.2.6'}},
        ]
        snapshot = self._collect(v6=entries)
        self.assertEqual(snapshot.state, 'Partial')
        self.assertEqual([r['destination'] for r in snapshot.records],
                         ['2001:db8::/64', '2001:db8:6::/64'])
        self.assertEqual(len(snapshot.errors), 4)
        self.assertIn('via family does not match host', snapshot.errors[0])
        self.assertIn('invalid via family', snapshot.errors[1])
        self.assertIn('invalid host', snapshot.errors[2])
        self.assertIn('missing reported host', snapshot.errors[3])

    def test_bad_nested_via_keeps_other_routes(self):
        snapshot = self._collect(v6=[
            {'dst':'2001:db8:a::/64','nexthops':[
                {'via':{'family':'inet6','host':'192.0.2.1'}, 'weight':1}]},
            {'dst':'2001:db8:b::/64', 'gateway':'2001:db8::1'},
        ])
        self.assertEqual(snapshot.state, 'Partial')
        self.assertEqual(len(snapshot.records), 1)
        self.assertEqual(snapshot.records[0]['gateway'], '2001:db8::1')
        self.assertIn('nexthops item 1', snapshot.errors[0])

    def test_existing_plain_gateway_is_unchanged(self):
        snapshot = self._collect(v4=[{'dst':'default','gateway':'192.0.2.254'}])
        self.assertEqual(snapshot.state, 'Collected', snapshot.errors)
        self.assertEqual(snapshot.records[0]['gateway'], '192.0.2.254')
        self.assertNotIn('via', snapshot.records[0]['_raw'])



class ZeroPrefixRouteDestination008(unittest.TestCase):
    """Independent iproute2 print_route() semantics for missing RTA_DST.

    Upstream ip/iproute.c prints a nonzero rtm_dst_len without RTA_DST as
    dst `0/N `, while a zero-length missing destination prints `default`.
    This suite tests only normalization of explicitly reported dst values.
    """
    def collect(self, v4=(), v6=()):
        queries = module.QUERIES['routes']
        return module.acquire('routes', runner=MockRunner({
            queries[0]: list(v4), queries[1]: list(v6),
        }), which=lambda _: '/usr/sbin/ip')

    def test_zero_prefix_routes_from_both_families_and_raw_provenance(self):
        snap = self.collect(
            v4=[{'dst': '0/8 ', 'dev': 'eth0'}, {'dst': '0/24', 'table': 'main'}],
            v6=[{'dst': '0/8 ', 'dev': 'eth1'}, {'dst': '0/64', 'table': 42}],
        )
        self.assertEqual(snap.state, 'Collected')
        self.assertEqual([r['destination'] for r in snap.records],
                         ['0.0.0.0/8', '0.0.0.0/24', '::/8', '::/64'])
        self.assertEqual([r['_raw']['dst'] for r in snap.records],
                         ['0/8 ', '0/24', '0/8 ', '0/64'])
        for record in snap.records:
            self.assertTrue(any('normalized from iproute2' in note for note in record['_notes']))
            self.assertEqual(record['_source'], snap.source)
        self.assertLess(module.address_sort_key('0.0.0.0/8', 'IPv4'),
                        module.address_sort_key('2001:db8::/64', 'IPv6'))

    def test_maximum_valid_family_prefix(self):
        snap = self.collect(v4=[{'dst':'0/32'}], v6=[{'dst':'0/128'}])
        self.assertEqual(snap.state, 'Collected')
        self.assertEqual([r['destination'] for r in snap.records],
                         ['0.0.0.0/32', '::/128'])

    def test_out_of_range_shorthand_is_partial_and_retains_valid_siblings(self):
        snap = self.collect(
            v4=[{'dst':'0/33'}, {'dst':'0/8'}, {'dst':'0/129'}, {'dst':'198.51.100.0/24'}],
            v6=[{'dst':'0/129'}, {'dst':'0/24'}, {'dst':'0/999'}],
        )
        self.assertEqual(snap.state, 'Partial')
        self.assertEqual([r['destination'] for r in snap.records],
                         ['0.0.0.0/8', '198.51.100.0/24', '::/24'])
        self.assertEqual(len(snap.errors), 4)

    def test_explicit_default_and_regular_routes_unchanged(self):
        snap = self.collect(
            v4=[{'dst':'default', 'dev':'eth0'}, {'dst':'192.0.2.0/24'}],
            v6=[{'dst':'default'}, {'dst':'2001:db8::/64'}],
        )
        self.assertEqual(snap.state, 'Collected')
        self.assertEqual([r['destination'] for r in snap.records],
                         ['default', '192.0.2.0/24', 'default', '2001:db8::/64'])
        self.assertTrue(all(not r['_notes'] or not any('normalized from iproute2' in n for n in r['_notes'])
                            for r in snap.records))

    def test_missing_destination_still_rejected_no_default_inference(self):
        snap = self.collect(v4=[{'dev':'eth0'}, {'gateway':'192.0.2.1'},
                                {'table':'main'}, {'dst':'0/8'}, {'dst':'default'}])
        self.assertEqual(snap.state, 'Partial')
        self.assertEqual([r['destination'] for r in snap.records], ['0.0.0.0/8', 'default'])
        self.assertEqual(len(snap.errors), 3)
        self.assertTrue(all('lacks dst' in msg for msg in snap.errors))

    def test_other_malformed_shorthand_is_not_silently_coerced(self):
        snap = self.collect(v4=[{'dst':d} for d in
                          ('0/-8', '0/8.5', '0/008', '1/8', '0/', 0, {}, None)] +
                          [{'dst':'0/8'}])
        self.assertEqual(snap.state, 'Partial')
        self.assertEqual([r['destination'] for r in snap.records], ['0.0.0.0/8'])
        self.assertEqual(len(snap.errors), 8)


if __name__ == "__main__":
    unittest.main()
