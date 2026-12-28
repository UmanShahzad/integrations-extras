import logging
import os

import pytest

from datadog_checks.vpndetection import VpndetectionCheck
from datadog_checks.vpndetection.check import addresses, iso, to_log

from .conftest import START, fixture

pytestmark = pytest.mark.unit

TOR = '185.220.101.1'
VPN = '146.70.116.130'
ANYCAST = '2606:4700:4700::1111'


def sent(agent, check):
    return agent._sent_logs[check.check_id]


def test_keyless_run_logs_each_new_public_address(dd_run_check, agent, apis, clock, instance):
    apis.buckets['@network.client.ip'] = [TOR, '10.0.0.1', VPN, 'not-an-address', ANYCAST, '224.0.0.1']
    check = VpndetectionCheck('vpndetection', {}, [instance])

    dd_run_check(check)

    url, request = apis.datadog[0]
    assert url == 'https://api.datadoghq.com/api/v2/logs/analytics/aggregate'
    assert request['headers'] == {'DD-API-KEY': 'api-key', 'DD-APPLICATION-KEY': 'app-key'}
    assert request['json']['filter'] == {
        'query': '@network.client.ip:* -source:vpndetection',
        'from': iso(START - 3600),
        'to': iso(START),
    }
    assert request['json']['group_by'][0]['facet'] == '@network.client.ip'
    assert [url for _, url, _ in apis.lookups] == [
        'https://api.vpndetection.io/' + TOR,
        'https://api.vpndetection.io/' + VPN,
        'https://api.vpndetection.io/' + ANYCAST,
    ]
    assert all('Authorization' not in kwargs['headers'] for _, _, kwargs in apis.lookups)
    logs = sent(agent, check)
    assert [log['message'] for log in logs] == [
        f'{TOR}: Tor',
        f'{VPN}: VPN',
        f'{ANYCAST}: no VPN, Tor or relay detected',
    ]
    assert [log['status'] for log in logs] == ['warning', 'warning', 'info']
    assert logs[0]['network'] == {'client': {'ip': TOR}}
    assert logs[0]['timestamp'] == START * 1000
    assert logs[0]['vpndetection']['is_tor'] is True
    assert logs[0]['vpndetection']['tor'] == {'confidence': 'high', 'last_seen': '2026-11-21'}
    assert logs[0]['vpndetection']['partial'] is True
    assert 'relay' not in logs[0]['vpndetection']


def test_an_address_is_looked_up_once_per_cache_ttl(dd_run_check, agent, apis, clock, instance):
    apis.buckets['@network.client.ip'] = [TOR]
    check = VpndetectionCheck('vpndetection', {}, [instance])
    dd_run_check(check)

    clock.now += 60
    dd_run_check(check)
    assert apis.datadog[1][1]['json']['filter']['from'] == iso(START - 300)
    assert len(apis.lookups) == 1

    clock.now = START + 86400
    dd_run_check(check)
    assert len(apis.lookups) == 2
    assert len(sent(agent, check)) == 2


def test_the_cache_survives_a_restart(dd_run_check, agent, apis, clock, instance):
    apis.buckets['@network.client.ip'] = [TOR]
    dd_run_check(VpndetectionCheck('vpndetection', {}, [instance]))

    clock.now += 600
    dd_run_check(VpndetectionCheck('vpndetection', {}, [instance]))

    assert len(apis.lookups) == 1
    assert apis.datadog[1][1]['json']['filter']['from'] == iso(START - 300)


def test_a_paid_key_looks_up_in_batches(dd_run_check, agent, apis, clock, keyed_instance):
    apis.buckets['@network.client.ip'] = [VPN, TOR]
    check = VpndetectionCheck('vpndetection', {}, [keyed_instance])

    dd_run_check(check)

    [(method, url, kwargs)] = apis.lookups
    assert (method, url) == ('POST', 'https://api.vpndetection.io/batch')
    assert kwargs['json'] == {'ips': [VPN, TOR]}
    assert kwargs['headers']['Authorization'] == 'Bearer vpnd-key'
    log = sent(agent, check)[0]
    assert log['message'] == f'{VPN}: VPN (Mullvad), hosting (M247)'
    assert log['status'] == 'warning'
    assert log['vpndetection']['partial'] is False
    assert log['vpndetection']['vpn']['provider'] == 'mullvad'
    assert log['vpndetection']['is_resproxy'] is False


def test_a_plan_without_batches_looks_up_one_at_a_time(dd_run_check, agent, apis, clock, keyed_instance):
    apis.buckets['@network.client.ip'] = [VPN, TOR]
    apis.batch_status = 402
    check = VpndetectionCheck('vpndetection', {}, [keyed_instance])

    dd_run_check(check)
    apis.buckets['@network.client.ip'] = [ANYCAST]
    clock.now += 60
    dd_run_check(check)

    methods = [method for method, _, _ in apis.lookups]
    assert methods == ['POST', 'GET', 'GET', 'GET']
    assert len(sent(agent, check)) == 3


def test_addresses_left_over_go_first_next_run(dd_run_check, agent, apis, clock, instance):
    apis.buckets['@network.client.ip'] = [TOR, VPN, ANYCAST]
    check = VpndetectionCheck('vpndetection', {}, [dict(instance, max_lookups_per_run=2)])

    dd_run_check(check)
    assert [log['network']['client']['ip'] for log in sent(agent, check)] == [TOR, VPN]

    apis.buckets['@network.client.ip'] = []
    clock.now += 60
    dd_run_check(check)
    assert [log['network']['client']['ip'] for log in sent(agent, check)] == [TOR, VPN, ANYCAST]


def test_a_lookup_rate_limit_keeps_the_rest_for_later(dd_run_check, agent, apis, clock, instance):
    apis.buckets['@network.client.ip'] = [TOR, VPN]
    apis.lookup_status = 429
    check = VpndetectionCheck('vpndetection', {}, [instance])

    dd_run_check(check)
    assert sent(agent, check) == []

    apis.lookup_status = 200
    apis.buckets['@network.client.ip'] = []
    clock.now += 60
    dd_run_check(check)
    assert [log['network']['client']['ip'] for log in sent(agent, check)] == [TOR, VPN]


def said(caplog, words):
    return [
        (r.levelno, r.getMessage()) for r in caplog.records if r.levelno >= logging.WARNING and words in r.getMessage()
    ]


def test_a_429_with_retry_after_is_a_rate_limit(dd_run_check, agent, apis, clock, instance, caplog):
    apis.buckets['@network.client.ip'] = [TOR]
    apis.lookup_status = 429
    dd_run_check(VpndetectionCheck('vpndetection', {}, [instance]))

    [(level, message)] = said(caplog, 'rate limited')
    assert level == logging.WARNING
    assert 'retrying in 30 seconds' in message
    assert said(caplog, 'quota') == []


def test_a_used_up_quota_is_said_once_until_lookups_answer_again(dd_run_check, agent, apis, clock, instance, caplog):
    apis.buckets['@network.client.ip'] = [TOR]
    apis.lookup_status = 429
    apis.refusal_headers = {}
    check = VpndetectionCheck('vpndetection', {}, [instance])

    dd_run_check(check)
    clock.now += 60
    dd_run_check(check)
    [(level, _)] = said(caplog, 'quota is used up')
    assert level == logging.ERROR
    assert said(caplog, 'rate limited') == []
    assert sent(agent, check) == []

    apis.lookup_status = 200
    clock.now += 60
    dd_run_check(check)
    assert len(sent(agent, check)) == 1

    apis.lookup_status = 429
    apis.buckets['@network.client.ip'] = [VPN]
    clock.now += 60
    dd_run_check(check)
    assert len(said(caplog, 'quota is used up')) == 2


def test_a_batch_past_the_quota_says_so_once(dd_run_check, agent, apis, clock, keyed_instance, caplog):
    apis.buckets['@network.client.ip'] = [VPN, TOR]
    apis.batch_errors = {TOR: {'status': 429, 'error': 'turn on overage in Billing'}}
    check = VpndetectionCheck('vpndetection', {}, [keyed_instance])

    dd_run_check(check)
    clock.now += 60
    dd_run_check(check)

    [(level, message)] = said(caplog, 'quota is used up')
    assert level == logging.ERROR
    assert 'turn on overage in Billing' in message
    assert [log['network']['client']['ip'] for log in sent(agent, check)] == [VPN]
    assert list(check._state['pending']) == [TOR]


def test_a_datadog_rate_limit_skips_the_run_and_keeps_the_window(dd_run_check, agent, apis, clock, instance):
    apis.buckets['@network.client.ip'] = [TOR]
    apis.datadog_status = 429
    check = VpndetectionCheck('vpndetection', {}, [instance])

    dd_run_check(check)
    assert apis.lookups == []

    apis.datadog_status = 200
    clock.now += 60
    dd_run_check(check)
    assert apis.datadog[1][1]['json']['filter']['from'] == iso(START + 60 - 3600)
    assert len(sent(agent, check)) == 1


def test_a_refused_datadog_key_says_what_to_check(dd_run_check, agent, apis, clock, instance):
    apis.datadog_status = 403
    with pytest.raises(Exception, match='logs_read_data'):
        dd_run_check(VpndetectionCheck('vpndetection', {}, [instance]))


def test_a_refused_vpndetection_key_says_so(dd_run_check, agent, apis, clock, keyed_instance):
    apis.buckets['@network.client.ip'] = [TOR]
    apis.batch_status = 401
    with pytest.raises(Exception, match='vpndetection_api_key'):
        dd_run_check(VpndetectionCheck('vpndetection', {}, [keyed_instance]))


def test_logs_must_be_enabled(dd_run_check, datadog_agent, apis, clock, instance):
    with pytest.raises(Exception, match='logs_enabled'):
        dd_run_check(VpndetectionCheck('vpndetection', {}, [instance]))
    assert apis.datadog == []


def test_the_agent_api_key_and_site_are_the_defaults(dd_run_check, agent, apis, clock):
    agent._config.update({'api_key': 'agent-api-key', 'site': 'datadoghq.eu'})
    dd_run_check(VpndetectionCheck('vpndetection', {}, [{'datadog_app_key': 'app-key'}]))

    url, request = apis.datadog[0]
    assert url == 'https://api.datadoghq.eu/api/v2/logs/analytics/aggregate'
    assert request['headers']['DD-API-KEY'] == 'agent-api-key'


def test_an_app_hostname_names_its_site(dd_run_check, agent, apis, clock, instance):
    dd_run_check(VpndetectionCheck('vpndetection', {}, [dict(instance, datadog_site='app.datadoghq.eu')]))
    assert apis.datadog[0][0] == 'https://api.datadoghq.eu/api/v2/logs/analytics/aggregate'


def test_no_datadog_api_key_at_all(dd_run_check, agent, apis, clock):
    with pytest.raises(Exception, match='datadog_api_key'):
        dd_run_check(VpndetectionCheck('vpndetection', {}, [{'datadog_app_key': 'app-key'}]))


def test_a_query_and_several_attributes(dd_run_check, agent, apis, clock, instance):
    config = dict(
        instance,
        query='service:web env:prod',
        ip_attributes=['network.client.ip', '@network.destination.ip'],
    )
    apis.buckets = {'@network.client.ip': [TOR], '@network.destination.ip': [TOR, VPN]}
    check = VpndetectionCheck('vpndetection', {}, [config])

    dd_run_check(check)

    assert [request['json']['filter']['query'] for _, request in apis.datadog] == [
        '(service:web env:prod) @network.client.ip:* -source:vpndetection',
        '(service:web env:prod) @network.destination.ip:* -source:vpndetection',
    ]
    assert len(apis.lookups) == 2
    tor, vpn = sent(agent, check)
    assert tor['network'] == {'client': {'ip': TOR}, 'destination': {'ip': TOR}}
    assert vpn['network'] == {'destination': {'ip': VPN}}


def test_buckets_keyed_without_the_at_sign(dd_run_check, agent, apis, clock, instance):
    apis.facet_key = 'network.client.ip'
    apis.buckets['@network.client.ip'] = [TOR]
    check = VpndetectionCheck('vpndetection', {}, [instance])
    dd_run_check(check)
    assert len(sent(agent, check)) == 1


def test_a_bogon_answer_sends_no_log(dd_run_check, agent, apis, clock, instance):
    apis.answers[TOR] = {'ip': TOR, 'is_bogon': True, 'is_vpn': False}
    apis.buckets['@network.client.ip'] = [TOR]
    check = VpndetectionCheck('vpndetection', {}, [instance])
    dd_run_check(check)
    assert sent(agent, check) == []


def test_a_failed_log_query_raises_what_datadog_said(dd_run_check, agent, apis, clock, instance):
    apis.datadog_status = 400
    with pytest.raises(Exception, match='failed with 400.*refused'):
        dd_run_check(VpndetectionCheck('vpndetection', {}, [instance]))


def test_a_timed_out_log_query_still_uses_its_buckets(dd_run_check, agent, apis, clock, instance):
    apis.meta_status = 'timeout'
    apis.buckets['@network.client.ip'] = [TOR]
    check = VpndetectionCheck('vpndetection', {}, [instance])
    dd_run_check(check)
    assert len(sent(agent, check)) == 1


def test_a_rate_limited_batch_waits_for_the_next_run(dd_run_check, agent, apis, clock, keyed_instance):
    apis.buckets['@network.client.ip'] = [VPN, TOR]
    apis.batch_status = 429
    check = VpndetectionCheck('vpndetection', {}, [keyed_instance])

    dd_run_check(check)
    assert [method for method, _, _ in apis.lookups] == ['POST']

    apis.batch_status = 200
    apis.buckets['@network.client.ip'] = []
    clock.now += 60
    dd_run_check(check)
    assert apis.lookups[1][2]['json'] == {'ips': [VPN, TOR]}
    assert len(sent(agent, check)) == 2


def test_single_lookups_stop_at_the_time_budget(dd_run_check, agent, apis, clock, instance):
    apis.clock = clock
    apis.seconds_per_lookup = 30
    apis.buckets['@network.client.ip'] = [TOR, VPN, ANYCAST]
    check = VpndetectionCheck('vpndetection', {}, [instance])
    dd_run_check(check)
    assert len(apis.lookups) == 2
    assert check._state['pending'] == {ANYCAST: ['network.client.ip']}


def test_a_batch_entry_that_failed_is_retried(dd_run_check, agent, apis, clock, keyed_instance):
    apis.buckets['@network.client.ip'] = [VPN, TOR]
    apis.batch_errors = {TOR: {'status': 500, 'error': 'try again'}}
    check = VpndetectionCheck('vpndetection', {}, [keyed_instance])

    dd_run_check(check)
    assert [log['network']['client']['ip'] for log in sent(agent, check)] == [VPN]

    apis.batch_errors = {}
    apis.buckets['@network.client.ip'] = []
    clock.now += 60
    dd_run_check(check)
    assert apis.lookups[1][2]['json'] == {'ips': [TOR]}


def test_an_address_the_api_rejects_is_not_retried(dd_run_check, agent, apis, clock, instance):
    apis.status_by_address = {TOR: 400}
    apis.buckets['@network.client.ip'] = [TOR, VPN]
    check = VpndetectionCheck('vpndetection', {}, [instance])

    dd_run_check(check)
    clock.now += 60
    dd_run_check(check)

    assert len(apis.lookups) == 2
    assert [log['network']['client']['ip'] for log in sent(agent, check)] == [VPN]


def test_a_server_error_stops_the_lookups_until_the_next_run(dd_run_check, agent, apis, clock, instance):
    apis.status_by_address = {VPN: 503}
    apis.buckets['@network.client.ip'] = [TOR, VPN, ANYCAST]
    check = VpndetectionCheck('vpndetection', {}, [instance])
    dd_run_check(check)
    assert [log['network']['client']['ip'] for log in sent(agent, check)] == [TOR]
    assert list(check._state['pending']) == [VPN, ANYCAST]


def test_an_unreadable_saved_state_starts_over(dd_run_check, agent, apis, clock, instance):
    dd_run_check(VpndetectionCheck('vpndetection', {}, [instance]))
    check = VpndetectionCheck('vpndetection', {}, [instance])
    check.run_check_initializations()
    check.write_persistent_cache('state', 'not json')

    clock.now += 60
    dd_run_check(check)

    assert apis.datadog[1][1]['json']['filter']['from'] == iso(START + 60 - 3600)


def test_the_cache_keeps_the_newest_addresses(dd_run_check, agent, apis, clock, instance, monkeypatch):
    monkeypatch.setattr('datadog_checks.vpndetection.check.MAX_SEEN', 2)
    apis.clock = clock
    apis.seconds_per_lookup = 1
    apis.buckets['@network.client.ip'] = [TOR, VPN, ANYCAST]
    check = VpndetectionCheck('vpndetection', {}, [instance])
    dd_run_check(check)
    assert list(check._state['seen']) == [VPN, ANYCAST]


def test_an_attribute_inside_a_log_field_is_skipped():
    log = to_log(fixture('tor_keyless.json'), ['message.ip', 'network.client.ip'], START)
    assert log['message'] == f'{TOR}: Tor'
    assert log['network'] == {'client': {'ip': TOR}}


@pytest.mark.parametrize(
    'value, expected',
    [
        ('185.220.101.1', ['185.220.101.1']),
        ('185.220.101.1, 10.0.0.1, 8.8.8.8', ['185.220.101.1', '8.8.8.8']),
        ('2606:4700:4700:0:0:0:0:1111', ['2606:4700:4700::1111']),
        ('100.64.0.1', []),
        ('192.0.2.1', []),
        ('fe80::1', []),
        ('1.2.3.4:443', []),
        (None, []),
    ],
)
def test_addresses(value, expected):
    assert addresses(value) == expected


def test_a_keyless_vpn_log_marks_what_it_could_not_check():
    log = to_log(fixture('vpn_keyless.json'), ['network.client.ip'], START)
    assert log['message'] == f'{VPN}: VPN'
    assert log['vpndetection']['partial'] is True
    assert 'hostname' not in log['vpndetection']
    assert log['vpndetection']['asn']['asn'] == 9009


def test_a_missing_vpn_flag_reads_as_unchecked_never_clean():
    answer = {key: value for key, value in fixture('vpn_paid.json').items() if key not in ('is_vpn', 'vpn')}
    answer.update(is_hosting=False, hosting={})
    log = to_log(answer, ['network.client.ip'], START)
    assert log['message'] == f'{VPN}: no Tor or relay detected, VPN not checked'
    assert log['status'] == 'info'
    assert log['vpndetection']['partial'] is True


def test_a_clean_paid_answer():
    answer = dict(fixture('vpn_paid.json'), is_vpn=False, vpn={}, is_hosting=False, hosting={})
    log = to_log(answer, ['network.client.ip'], START)
    assert log['message'] == f'{VPN}: nothing detected'
    assert log['status'] == 'info'
    assert log['vpndetection']['partial'] is False


def test_an_isp_proxy_is_named_and_warned_about():
    detail = {'provider': 'brightdata', 'provider_name': 'Bright Data', 'confidence': 'high'}
    answer = dict(fixture('vpn_paid.json'), is_vpn=False, vpn={}, is_hosting=False, hosting={})
    answer.update(is_ispproxy=True, ispproxy=detail)
    log = to_log(answer, ['network.client.ip'], START)
    assert log['message'] == f'{VPN}: ISP proxy (Bright Data)'
    assert log['status'] == 'warning'
    assert log['vpndetection']['ispproxy'] == detail
    assert log['vpndetection']['partial'] is False


def test_an_answer_without_the_isp_proxy_flag_is_never_clean():
    answer = dict(fixture('vpn_paid.json'), is_vpn=False, vpn={}, is_hosting=False, hosting={})
    del answer['is_ispproxy'], answer['ispproxy']
    log = to_log(answer, ['network.client.ip'], START)
    assert log['message'] == f'{VPN}: no VPN, Tor or relay detected'
    assert log['vpndetection']['partial'] is True
    assert 'is_ispproxy' not in log['vpndetection']


@pytest.mark.skipif(not os.environ.get('VPNDETECTION_LIVE'), reason='VPNDETECTION_LIVE=1 calls the live API')
def test_live_lookup(dd_run_check, agent, instance):
    check = VpndetectionCheck('vpndetection', {}, [instance])
    check.load_configuration_models()
    check._configure()
    assert check._get(TOR)['is_tor'] is True
