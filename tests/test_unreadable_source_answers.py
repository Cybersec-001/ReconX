"""A 200 that is not JSON is an unreadable answer, not an outage."""
import app


class HtmlResponse:
    status_code = 200

    def json(self):
        raise ValueError('Expecting value: line 1 column 1 (char 0)')


def _serve(monkeypatch, response):
    monkeypatch.setattr(app.requests, 'get', lambda *a, **k: response)


def test_crt_sh_html_answer_says_it_could_not_be_read(monkeypatch):
    _serve(monkeypatch, HtmlResponse())
    out = app.get_crt_subdomains('example.com')
    assert 'could not be read' in out
    assert 'unavailable' not in out


def test_wayback_html_answer_says_it_could_not_be_read(monkeypatch):
    _serve(monkeypatch, HtmlResponse())
    out = app.get_wayback_urls('example.com')
    assert 'could not be read' in out
    assert 'unavailable' not in out
