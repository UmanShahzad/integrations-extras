import json
import os
from unittest import mock
from urllib.parse import urlparse

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
START = 1763730000
FIXTURES = {
    '185.220.101.1': 'tor_keyless.json',
    '146.70.116.130': 'vpn_keyless.json',
    '2606:4700:4700::1111': 'anycast_keyless.json',
}


@pytest.fixture(scope='session')
def dd_environment():
    yield


@pytest.fixture
def instance():
    return {'datadog_app_key': 'app-key', 'datadog_api_key': 'api-key'}


@pytest.fixture
def keyed_instance(instance):
    return dict(instance, vpndetection_api_key='vpnd-key')


@pytest.fixture
def agent(datadog_agent):
    datadog_agent._config['logs_enabled'] = True
    return datadog_agent


@pytest.fixture
def clock(monkeypatch):
    clock = Clock(START)
    monkeypatch.setattr('datadog_checks.vpndetection.check.time', clock)
    return clock


@pytest.fixture
def apis():
    apis = FakeApis()
    with mock.patch('requests.Session.request', side_effect=apis.request):
        yield apis


def fixture(name):
    with open(os.path.join(HERE, 'fixtures', name), encoding='utf-8') as f:
        return json.load(f)


class Clock:
    def __init__(self, now):
        self.now = now

    def time(self):
        return self.now

    def monotonic(self):
        return self.now


class FakeResponse:
    def __init__(self, status_code, body=None, headers=None):
        self.status_code = status_code
        self.headers = headers or {}
        self._body = body
        self.text = json.dumps(body)

    def json(self):
        return self._body


class FakeApis:
    """Datadog's log aggregation endpoint and VPNDetection's lookups, as their docs describe them."""

    def __init__(self):
        self.buckets = {}
        self.answers = {address: fixture(name) for address, name in FIXTURES.items()}
        self.paid = fixture('vpn_paid.json')
        self.datadog = []
        self.lookups = []
        self.datadog_status = 200
        self.lookup_status = 200
        self.batch_status = 200
        self.batch_errors = {}
        self.refusal_headers = {'Retry-After': '30'}
        self.status_by_address = {}
        self.meta_status = 'done'
        self.facet_key = None
        self.clock = None
        self.seconds_per_lookup = 0

    def request(self, method, url, **kwargs):
        parsed = urlparse(url)
        if parsed.path == '/api/v2/logs/analytics/aggregate':
            return self.aggregate(url, kwargs)
        self.lookups.append((method, url, kwargs))
        if self.clock:
            self.clock.now += self.seconds_per_lookup
        if method.upper() == 'POST':
            return self.batch(kwargs)
        status = self.status_by_address.get(parsed.path[1:], self.lookup_status)
        if status != 200:
            return FakeResponse(status, {'error': 'refused'}, self.refusal_headers)
        return FakeResponse(200, self.answer(parsed.path[1:], kwargs))

    def aggregate(self, url, kwargs):
        self.datadog.append((url, kwargs))
        if self.datadog_status != 200:
            return FakeResponse(self.datadog_status, {'errors': ['refused']}, {'X-RateLimit-Reset': '42'})
        facet = kwargs['json']['group_by'][0]['facet']
        key = self.facet_key or facet
        buckets = [{'by': {key: value}, 'computes': {'c0': 1}} for value in self.buckets.get(facet, [])]
        return FakeResponse(200, {'data': {'buckets': buckets}, 'meta': {'status': self.meta_status}})

    def batch(self, kwargs):
        if self.batch_status != 200:
            return FakeResponse(self.batch_status, {'error': 'refused'}, self.refusal_headers)
        addresses = [address for address in kwargs['json']['ips'] if address not in self.batch_errors]
        results = {address: self.answer(address, kwargs) for address in addresses}
        return FakeResponse(200, {'results': results, 'errors': dict(self.batch_errors)})

    def answer(self, address, kwargs):
        if 'Authorization' in kwargs['headers'] and address == self.paid['ip']:
            return self.paid
        default = {'ip': address, 'is_bogon': False, 'is_vpn': False, 'is_relay': False, 'is_tor': False}
        return self.answers.get(address, default)
