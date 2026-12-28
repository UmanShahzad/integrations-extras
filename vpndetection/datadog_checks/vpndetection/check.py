import ipaddress
import time
from datetime import datetime, timezone

from datadog_checks.base import AgentCheck, ConfigurationError
from datadog_checks.base.utils.format import json

from .__about__ import __version__
from .config_models import ConfigMixin

try:
    import datadog_agent
except ImportError:
    from datadog_checks.base.stubs import datadog_agent

LOOKUP_URL = 'https://api.vpndetection.io/'
EXCLUDE_OWN_LOGS = '-source:vpndetection'
STATE_KEY = 'state'
FIRST_LOOKBACK = 3600
OVERLAP = 300
MAX_WINDOW = 3600
MAX_BUCKETS = 10000
MAX_SEEN = 100000
BATCH_SIZE = 1000
LOOKUP_BUDGET = 45

ANONYMIZERS = ('vpn', 'tor', 'relay', 'resproxy', 'dcproxy', 'mobproxy', 'ispproxy', 'pubproxy')
LABELS = {
    'vpn': 'VPN',
    'tor': 'Tor',
    'relay': 'privacy relay',
    'resproxy': 'residential proxy',
    'dcproxy': 'datacenter proxy',
    'mobproxy': 'mobile proxy',
    'ispproxy': 'ISP proxy',
    'pubproxy': 'public proxy',
    'hosting': 'hosting',
    'cdn': 'CDN',
    'bot': 'bot',
}
# A plan without these flags leaves them out: a missing flag means unchecked, never clean.
PAID_FLAGS = (
    'is_hosting',
    'is_cdn',
    'is_resproxy',
    'is_dcproxy',
    'is_mobproxy',
    'is_ispproxy',
    'is_pubproxy',
)
# The VPN flag takes a key, a free one included, so a lookup without one can leave it out too.
CHECKED_FLAGS = ('is_vpn',) + PAID_FLAGS


class VpndetectionCheck(AgentCheck, ConfigMixin):
    __NAMESPACE__ = 'vpndetection'

    def __init__(self, name, init_config, instances):
        super().__init__(name, init_config, instances)
        self._state = None
        self._batch = True
        self._quota_used_up = False
        self.check_initializations.append(self._configure)

    def check(self, _):
        if not self.logs_enabled:
            raise ConfigurationError('Log collection is disabled: set `logs_enabled: true` in datadog.yaml')
        state = self._read_state()
        now = int(time.time())
        start = max(state['to'] - OVERLAP, now - MAX_WINDOW) if state['to'] else now - FIRST_LOOKBACK
        found = self._find_addresses(start, now)
        if found is None:
            return
        state['to'] = now
        queue = dict(state['pending'])
        for address, attributes in found.items():
            if now - state['seen'].get(address, 0) >= self._cache_ttl:
                queue[address] = sorted(set(queue.get(address, [])) | attributes)
        answers = self._look_up(list(queue)[: self._max_lookups])
        for address, answer in answers.items():
            state['seen'][address] = now
            if not answer.get('is_bogon'):
                self.send_log(to_log(answer, queue[address], now))
        left = [address for address in queue if address not in answers]
        state['pending'] = {address: queue[address] for address in left[: self._max_lookups * 10]}
        self._write_state(state, now)

    def _configure(self):
        config = self.config
        site = config.datadog_site or datadog_agent.get_config('site') or 'datadoghq.com'
        api_key = config.datadog_api_key or datadog_agent.get_config('api_key')
        if not api_key:
            raise ConfigurationError('No Datadog API key: set `datadog_api_key`')
        self._logs_url = f"https://api.{site.removeprefix('app.')}/api/v2/logs/analytics/aggregate"
        self._datadog_headers = {'DD-API-KEY': api_key, 'DD-APPLICATION-KEY': config.datadog_app_key}
        self._lookup_headers = {'User-Agent': f'datadog-vpndetection/{__version__}'}
        if config.vpndetection_api_key:
            self._lookup_headers['Authorization'] = f'Bearer {config.vpndetection_api_key}'
        else:
            self._batch = False
        query = (config.query or '').strip()
        self._query = '' if query == '*' else query
        self._attributes = [name.removeprefix('@') for name in config.ip_attributes or ['network.client.ip']]
        self._cache_ttl = 86400 if config.cache_ttl is None else config.cache_ttl
        self._max_lookups = max(config.max_lookups_per_run or 1000, 1)

    # Finding the addresses in the logs

    def _find_addresses(self, start, end):
        """Each address in the window's logs with its attributes, or None when Datadog rate limits."""
        found = {}
        for attribute in self._attributes:
            facet = '@' + attribute
            query = f'({self._query}) ' if self._query else ''
            body = {
                'filter': {
                    'query': f'{query}{facet}:* {EXCLUDE_OWN_LOGS}',
                    'from': iso(start),
                    'to': iso(end),
                },
                'compute': [{'aggregation': 'count', 'type': 'total'}],
                'group_by': [
                    {
                        'facet': facet,
                        'limit': MAX_BUCKETS,
                        'sort': {'aggregation': 'count', 'order': 'desc', 'type': 'measure'},
                    }
                ],
            }
            response = self.http.post(self._logs_url, json=body, headers=self._datadog_headers, persist=True)
            if response.status_code == 429:
                self.log.warning(
                    'Datadog rate limited the log query, retrying in %s seconds',
                    response.headers.get('X-RateLimit-Reset', 'a few'),
                )
                return None
            if response.status_code in (401, 403):
                raise ConfigurationError(
                    f'Datadog refused the log query ({response.status_code}): check `datadog_api_key`, '
                    '`datadog_app_key` and that the application key has the `logs_read_data` permission'
                )
            if response.status_code != 200:
                raise Exception(f'Datadog log query failed with {response.status_code}: {response.text}')
            data = response.json()
            if (data.get('meta') or {}).get('status') == 'timeout':
                self.log.warning('Datadog timed out on the log query for %s, so it may miss addresses', facet)
            for bucket in (data.get('data') or {}).get('buckets') or []:
                by = bucket.get('by') or {}
                for address in addresses(by.get(facet, by.get(attribute))):
                    found.setdefault(address, set()).add(attribute)
        return found

    # Looking them up

    def _look_up(self, queue):
        """The answer for each address reached before a rate limit, a failure or the time budget."""
        answers = {}
        while queue and self._batch:
            batch = self._get_batch(queue[:BATCH_SIZE])
            if batch is None:
                if self._batch:
                    return answers
                break
            answers.update(batch)
            queue = queue[BATCH_SIZE:]
        deadline = time.monotonic() + LOOKUP_BUDGET
        for address in queue:
            if time.monotonic() > deadline:
                break
            answer = self._get(address)
            if answer is None:
                break
            answers[address] = answer
        return answers

    def _get_batch(self, batch):
        url = LOOKUP_URL + 'batch'
        response = self.http.post(url, json={'ips': batch}, headers=self._lookup_headers, persist=True)
        if response.status_code == 402:
            self.log.info('This VPNDetection plan looks up one address per request')
            self._batch = False
            return None
        if not self._usable(response):
            return None
        data = response.json()
        errors = data.get('errors') or {}
        for address, error in errors.items():
            self.log.debug('VPNDetection could not look up %s: %s', address, error)
        results = data.get('results') or {}
        # A batch that runs past the quota still answers 200, with a 429 for each address left out.
        refused = [error for error in errors.values() if error.get('status') == 429]
        if refused:
            self._report_used_up_quota(refused[0].get('error'))
        elif results:
            self._quota_used_up = False
        return results

    def _get(self, address):
        response = self.http.get(LOOKUP_URL + address, headers=self._lookup_headers, persist=True)
        if response.status_code == 400:
            return {'ip': address, 'is_bogon': True}
        if not self._usable(response):
            return None
        self._quota_used_up = False
        return response.json()

    def _usable(self, response):
        if response.status_code == 401:
            raise ConfigurationError('VPNDetection refused the API key: check `vpndetection_api_key`')
        if response.status_code == 429:
            # A rate limit says when to retry. A 429 without `Retry-After` is a used-up quota.
            retry_after = response.headers.get('Retry-After')
            if retry_after is None:
                self._report_used_up_quota(response.text)
            else:
                self.log.warning('VPNDetection rate limited the lookups, retrying in %s seconds', retry_after)
            return False
        if response.status_code != 200:
            self.log.warning('VPNDetection lookup failed with %s: %s', response.status_code, response.text)
            return False
        return True

    def _report_used_up_quota(self, reason):
        # An error once, not at every run until the quota comes back.
        report = self.log.debug if self._quota_used_up else self.log.error
        report('VPNDetection lookup quota is used up, addresses wait for the next quota period: %s', reason)
        self._quota_used_up = True

    # State kept between runs and Agent restarts

    def _read_state(self):
        if self._state is None:
            try:
                self._state = json.decode(self.read_persistent_cache(STATE_KEY) or '{}')
            except ValueError:
                self.log.warning('Ignoring an unreadable saved state')
                self._state = {}
            self._state.setdefault('to', 0)
            self._state.setdefault('seen', {})
            self._state.setdefault('pending', {})
        return self._state

    def _write_state(self, state, now):
        seen = {address: t for address, t in state['seen'].items() if now - t < self._cache_ttl}
        if len(seen) > MAX_SEEN:
            seen = dict(sorted(seen.items(), key=lambda item: item[1])[-MAX_SEEN:])
        state['seen'] = seen
        self.write_persistent_cache(STATE_KEY, json.encode(state))


def addresses(value):
    """The global addresses in an attribute's value, which may list several separated by commas."""
    found = []
    for part in str(value or '').split(','):
        try:
            address = ipaddress.ip_address(part.strip())
        except ValueError:
            continue
        if address.is_global and not address.is_multicast:
            found.append(str(address))
    return found


def to_log(answer, attributes, now):
    """The log for one address: the answer under `vpndetection`, the address under each of its attributes."""
    detail = prune(answer)
    detail['partial'] = any(not isinstance(answer.get(flag), bool) for flag in CHECKED_FLAGS)
    labels = []
    for name, label in LABELS.items():
        if answer.get('is_' + name) is True:
            provider = (answer.get(name) or {}).get('provider_name')
            labels.append(f'{label} ({provider})' if provider else label)
    if labels:
        summary = ', '.join(labels)
    elif not isinstance(answer.get('is_vpn'), bool):
        summary = 'no Tor or relay detected, VPN not checked'
    else:
        summary = 'no VPN, Tor or relay detected' if detail['partial'] else 'nothing detected'
    anonymized = any(answer.get('is_' + name) is True for name in ANONYMIZERS)
    log = {
        'timestamp': now,
        'message': f"{answer.get('ip')}: {summary}",
        'status': 'warning' if anonymized else 'info',
        'vpndetection': detail,
    }
    for attribute in attributes:
        *parents, leaf = attribute.split('.')
        node = log
        for parent in parents:
            node = node.setdefault(parent, {})
            if not isinstance(node, dict):
                break
        else:
            node[leaf] = answer.get('ip')
    return log


def prune(value):
    """The value without its empty strings, objects and lists, which say nothing in a log."""
    if isinstance(value, dict):
        pruned = {key: prune(item) for key, item in value.items()}
        return {key: item for key, item in pruned.items() if item not in ('', None, {}, [])}
    if isinstance(value, list):
        return [item for item in (prune(item) for item in value) if item not in ('', None, {}, [])]
    return value


def iso(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
