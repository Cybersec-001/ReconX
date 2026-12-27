"""Unit tests for ReconX intel helpers (shodan/censys/hibp/crt.sh/virustotal); network is mocked."""
import app


class FakeResp:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


def fake_get(monkeypatch, resp=None, exc=None):
    def _get(*args, **kwargs):
        if exc is not None:
            raise exc
        return resp
    monkeypatch.setattr(app.requests, 'get', _get)


def test_shodan_unavailable_without_key(monkeypatch):
    monkeypatch.setattr(app, 'shodan_api', None)
    assert 'SHODAN_API_KEY' in app.get_shodan_scan('1.2.3.4')


def test_shodan_aggregates_host_data(monkeypatch):
    class FakeAPI:
        def host(self, ip):
            return {
                'ip_str': ip, 'org': 'Example Org', 'isp': 'Example ISP', 'asn': 'AS123',
                'city': 'Pune', 'country_name': 'India',
                'hostnames': ['a.example.com'], 'ports': [443, 80],
                'data': [{'port': 443}, {'port': 80, 'transport': 'tcp'}, {'port': 443}],
                'last_update': '2026-10-01',
            }
    monkeypatch.setattr(app, 'shodan_api', FakeAPI())
    out = app.get_shodan_scan('1.2.3.4')
    assert out['organization'] == 'Example Org'
    assert out['location'] == 'Pune, India'
    assert out['open_ports'] == [80, 443]
    assert out['services'] == ['443/tcp', '80/tcp']


def test_shodan_api_error_returns_string(monkeypatch):
    class FakeAPI:
        def host(self, ip):
            raise app.shodan.APIError('no information available')
    monkeypatch.setattr(app, 'shodan_api', FakeAPI())
    out = app.get_shodan_scan('1.2.3.4')
    assert out.startswith('Error: lookup failed (ref ')
    assert 'no information available' not in out


def test_censys_success_and_empty(monkeypatch):
    payload = {'result': {'hits': []}}
    fake_get(monkeypatch, resp=FakeResp(200, payload))
    assert app.get_censys_data('example.com') == payload
    fake_get(monkeypatch, resp=FakeResp(403))
    assert app.get_censys_data('example.com') == 'No Censys data available'


def test_censys_exception_fallback(monkeypatch):
    fake_get(monkeypatch, exc=RuntimeError('timeout'))
    out = app.get_censys_data('example.com')
    assert out.startswith('Censys Error: lookup failed (ref ')
    assert 'timeout' not in out


def test_hibp_status_branches(monkeypatch):
    fake_get(monkeypatch, resp=FakeResp(200, [{'Name': 'SomeBreach'}]))
    assert app.get_hibp_breaches('a@b.com') == [{'Name': 'SomeBreach'}]
    fake_get(monkeypatch, resp=FakeResp(404))
    assert app.get_hibp_breaches('a@b.com') == 'No breaches found'
    fake_get(monkeypatch, resp=FakeResp(429))
    assert app.get_hibp_breaches('a@b.com') == 'Unable to check breaches'


def test_hibp_exception_fallback(monkeypatch):
    fake_get(monkeypatch, exc=RuntimeError('down'))
    out = app.get_hibp_breaches('a@b.com')
    assert out.startswith('HIBP Error: lookup failed (ref ')
    assert 'down' not in out


def test_crt_subdomains_split_deduped_sorted(monkeypatch):
    payload = [
        {'name_value': 'b.example.com\na.example.com'},
        {'name_value': 'a.example.com'},
        {'name_value': ' c.example.com '},
    ]
    fake_get(monkeypatch, resp=FakeResp(200, payload))
    assert app.get_crt_subdomains('example.com') == ['a.example.com', 'b.example.com', 'c.example.com']
    fake_get(monkeypatch, resp=FakeResp(502))
    assert app.get_crt_subdomains('example.com') == 'No subdomain data available'


def test_crt_subdomains_exception_fallback(monkeypatch):
    fake_get(monkeypatch, exc=RuntimeError('boom'))
    assert 'unavailable' in app.get_crt_subdomains('example.com')


def test_virustotal_branches(monkeypatch):
    payload = {'data': {'id': 'example.com'}}
    fake_get(monkeypatch, resp=FakeResp(200, payload))
    assert app.get_virustotal_data('example.com') == payload
    fake_get(monkeypatch, resp=FakeResp(401))
    assert app.get_virustotal_data('example.com') == 'No VirusTotal data available'
    fake_get(monkeypatch, exc=RuntimeError('nope'))
    out = app.get_virustotal_data('example.com')
    assert out.startswith('VirusTotal Error: lookup failed (ref ')
    assert 'nope' not in out


def test_crt_subdomains_skips_malformed_rows(monkeypatch):
    # A single bad row used to raise, and the caller then reported the whole
    # certificate source as unavailable.
    payload = [
        {'name_value': 'a.example.com'},
        {'name_value': None},
        {'issuer_name': 'row with no name_value'},
        'not-a-row',
        {'name_value': 'B.Example.com'},
    ]
    fake_get(monkeypatch, resp=FakeResp(200, payload))
    assert app.get_crt_subdomains('example.com') == ['a.example.com', 'b.example.com']


def test_wayback_skips_rows_that_are_too_short(monkeypatch):
    # The CDX answer is a header row plus one row per capture; a short row used
    # to raise and lose every URL in the response.
    payload = [
        ['urlkey', 'timestamp', 'original'],
        ['a', '20200101000000', 'http://example.com/a'],
        ['b', '20200101000000'],
        ['c', '20200101000000', 'http://example.com/c'],
        ['d', '20200101000000', 'http://example.com/a'],
    ]
    fake_get(monkeypatch, resp=FakeResp(200, payload))
    assert app.get_wayback_urls('example.com') == ['http://example.com/a', 'http://example.com/c']

    fake_get(monkeypatch, resp=FakeResp(200, {'message': 'not a list'}))
    assert app.get_wayback_urls('example.com') == 'No Wayback Machine data available'


def test_shodan_services_ignore_records_without_a_port(monkeypatch):
    # A record with no port says nothing about a service; it used to appear as
    # "None/tcp" in the report.
    class FakeAPI:
        def host(self, ip):
            return {'ip_str': ip, 'data': [{'port': 443}, {'transport': 'tcp'}, {'port': None}],
                    'ports': [443]}
    monkeypatch.setattr(app, 'shodan_api', FakeAPI())
    out = app.get_shodan_scan('1.2.3.4')
    assert out['services'] == ['443/tcp']


def test_shodan_odd_payload_does_not_take_the_scan_down(monkeypatch):
    # Every other source degrades to a message; Shodan only caught its own
    # APIError, so an unexpected shape raised straight out of the scan.
    class BadAPI:
        def host(self, ip):
            return {'data': 'not-a-list'}
    monkeypatch.setattr(app, 'shodan_api', BadAPI())
    out = app.get_shodan_scan('1.2.3.4')
    assert out.startswith('Error: lookup failed (ref ')
    assert 'not-a-list' not in out


def test_crt_subdomains_says_so_when_the_body_is_empty(monkeypatch):
    # A 200 with nothing usable in it is not a list of zero subdomains: the
    # page and the PDF both print a message for the other outcomes.
    fake_get(monkeypatch, resp=FakeResp(200, []))
    assert app.get_crt_subdomains('example.com') == 'No subdomain data available'


def test_crt_subdomains_reports_rate_limiting(monkeypatch):
    fake_get(monkeypatch, resp=FakeResp(429))
    assert 'rate limiting' in app.get_crt_subdomains('example.com')


def test_wayback_reports_rate_limiting(monkeypatch):
    # The CDX endpoint answers 429 under load, which read as "no data".
    fake_get(monkeypatch, resp=FakeResp(429))
    assert 'rate limiting' in app.get_wayback_urls('example.com')
