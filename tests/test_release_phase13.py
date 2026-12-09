"""Release configuration, production serving and safety regressions."""

from dataclasses import replace
import importlib
import json
import logging
import sys

import pytest

from reconai.core import config
from reconai.core.logging import SafeFormatter
from reconai.version import __version__
from web.serve import Settings
from web.telemetry import JsonLogFormatter


@pytest.fixture
def environment(monkeypatch):
    for key in ("RECON_HOST", "RECON_PORT", "RECON_WSGI_THREADS", "RECON_PUBLIC_URL", "RECON_TRUSTED_PROXY", "FLASK_DEBUG", "RECON_DEBUG", "AI_FALLBACK_PROVIDER"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr('web.serve.CONFIG', replace(config.CONFIG, ai_provider='ollama', ai_model=''))


@pytest.mark.parametrize('name,value', [
    ('RECON_PORT', 'oops'), ('RECON_PORT', '0'), ('RECON_PORT', '65536'),
    ('RECON_WSGI_THREADS', '0'), ('RECON_WSGI_THREADS', '17'),
    ('RECON_HOST', 'localhost'), ('RECON_HOST', '0.0.0.0'),
    ('RECON_PUBLIC_URL', 'http://example.test'), ('RECON_PUBLIC_URL', 'https://u:p@example.test'),
    ('RECON_TRUSTED_PROXY', '*'), ('FLASK_DEBUG', 'true'), ('RECON_DEBUG', 'typo'),
])
def test_invalid_deployment_fails_closed(environment, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError):
        Settings.load()


def test_loopback_default_and_bounded_waitress(environment):
    settings = Settings.load()
    assert (settings.host, settings.port, settings.threads) == ('127.0.0.1', 5000, 4)
    args = settings.waitress_arguments()
    assert args['expose_tracebacks'] is False and args['clear_untrusted_proxy_headers']
    assert 'trusted_proxy' not in args and args['max_request_body_size'] == 65536


def test_https_requires_stable_secret_and_exact_proxy(environment, monkeypatch):
    monkeypatch.setenv('RECON_PUBLIC_URL', 'https://recon.example.test')
    monkeypatch.delenv('RECON_SESSION_SECRET', raising=False)
    with pytest.raises(ValueError, match='SESSION_SECRET'):
        Settings.load()
    monkeypatch.setenv('RECON_SESSION_SECRET', 's' * 40)
    with pytest.raises(ValueError, match='TRUSTED_PROXY'):
        Settings.load()
    monkeypatch.setenv('RECON_TRUSTED_PROXY', '127.0.0.1')
    settings = Settings.load()
    from flask import Flask
    app = Flask('release-test')
    settings.configure(app)
    assert app.config['SESSION_COOKIE_SECURE'] and not app.debug
    assert 'recon.example.test' in app.config['TRUSTED_HOSTS']
    assert settings.waitress_arguments()['trusted_proxy_count'] == 1


@pytest.mark.parametrize('field,value', [('http_timeout', 0), ('connect_timeout', float('nan')), ('max_concurrency', 201), ('nvd_max_pages', 51), ('nvd_page_size', 2001), ('ai_max_tokens', 8193), ('dkim_selectors', ('bad.selector',)), ('ollama_host', 'http://user:secret@localhost'), ('deepseek_base_url', 'https://api.example.test:99999'), ('user_agent', 'bad\r\nheader')])
def test_invalid_operator_tuning_rejected(field, value):
    with pytest.raises(ValueError):
        replace(config.CONFIG, **{field: value}).validate()


@pytest.mark.parametrize('name,value', [('RECON_MAX_CONCURRENCY', 'bad'), ('RECON_REQUIRE_AUTH', 'treu')])
def test_invalid_environment_is_not_silently_replaced(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        config.Config()


def test_database_path_is_configurable_without_creation(tmp_path, monkeypatch):
    destination = tmp_path / 'private' / 'recon.sqlite3'
    monkeypatch.setenv('RECON_DB_PATH', str(destination))
    assert config.Config().db_path == destination
    assert not destination.exists()


def test_log_redaction_in_message_and_exception(monkeypatch):
    secret = 'test-secret-"\\quoted'
    monkeypatch.setenv('DEEPSEEK_API_KEY', secret)
    try:
        raise RuntimeError('Provider credential: ' + secret)
    except RuntimeError:
        record = logging.LogRecord('test', logging.ERROR, __file__, 1, 'Failure %s', (secret,), sys.exc_info())
    for formatter in (SafeFormatter(), JsonLogFormatter()):
        formatted = formatter.format(record)
        assert secret not in formatted and '[REDACTED]' in formatted
        if isinstance(formatter, JsonLogFormatter):
            assert secret not in json.loads(formatted)['exception']


def test_configuration_check_has_no_database_or_server_side_effect(environment, monkeypatch, capsys):
    from web import serve
    monkeypatch.setattr('reconai.core.database.init_db', lambda *_: pytest.fail('must not open DB'))
    monkeypatch.setattr('waitress.server.create_server', lambda *_a, **_k: pytest.fail('must not bind'))
    assert serve.main(['--check']) == 0
    assert __version__ in capsys.readouterr().out


def test_server_closes_and_stops_worker_on_interrupt(environment, monkeypatch):
    from web import serve
    web = importlib.import_module('web.app')
    events = []
    class Dispatcher:
        def shutdown(self, **_kwargs):
            events.append('drain')
    class Server:
        task_dispatcher = Dispatcher()
        def run(self):
            raise KeyboardInterrupt
        def close(self):
            events.append('close')
    monkeypatch.setattr('waitress.server.create_server', lambda *_a, **_k: Server())
    monkeypatch.setattr(web, 'initialize_application', lambda **_kw: events.append('initialize'))
    monkeypatch.setattr(web, 'stop_worker', lambda: events.append('stop'))
    monkeypatch.setattr('reconai.core.logging.configure_logging', lambda: None)
    monkeypatch.setattr(serve.Settings, 'configure', lambda *_a: None)
    assert serve.main([]) == 0
    assert events == ['initialize', 'close', 'drain', 'stop']


def test_security_headers_and_forwarded_headers_are_not_blindly_trusted():
    web = importlib.import_module('web.app')
    response = web.app.test_client().get('/health/live', headers={'X-Forwarded-Proto': 'https'})
    assert 'Strict-Transport-Security' not in response.headers
    csp = response.headers['Content-Security-Policy']
    assert "script-src 'self'" in csp and 'unsafe-eval' not in csp
    response = web.app.test_client().get('/health/live', base_url='https://localhost')
    assert response.headers['Strict-Transport-Security'] == 'max-age=31536000'


def test_cli_version(capsys):
    from reconai.cli import main
    with pytest.raises(SystemExit) as result:
        main(['--version'])
    assert result.value.code == 0
    assert capsys.readouterr().out.strip() == f'ReconAI {__version__}'


@pytest.mark.parametrize('changes', [
    {'ai_provider': 'unknown'}, {'ai_model': 'ollama/'},
    {'ai_provider': 'deepseek', 'deepseek_api_key': ''},
    {'ai_provider': 'deepseek', 'deepseek_api_key': 'synthetic-key', 'deepseek_base_url': 'http://example.test'},
    {'ollama_model': 'two models'},
])
def test_invalid_ai_configuration_is_clear_and_does_not_call_provider(changes, monkeypatch):
    monkeypatch.setattr('requests.sessions.Session.request', lambda *_a, **_k: pytest.fail('configuration is offline'))
    with pytest.raises(ValueError):
        replace(config.CONFIG, **changes).validate()


def test_cloud_failover_is_refused(monkeypatch):
    monkeypatch.setenv('AI_FALLBACK_PROVIDER', 'deepseek')
    with pytest.raises(ValueError, match='cloud switching is explicit'):
        config.CONFIG.validate()


def test_startup_failure_does_not_leave_worker_or_server(environment, monkeypatch):
    from web import serve
    web = importlib.import_module('web.app')
    events = []
    def bind_failure(*_a, **_k):
        raise OSError('synthetic occupied port')
    monkeypatch.setattr('waitress.server.create_server', bind_failure)
    monkeypatch.setattr(web, 'initialize_application', lambda **_k: pytest.fail('must bind before worker startup'))
    monkeypatch.setattr(web, 'stop_worker', lambda: events.append('stop'))
    monkeypatch.setattr('reconai.core.logging.configure_logging', lambda: None)
    monkeypatch.setattr(serve.Settings, 'configure', lambda *_a: None)
    assert serve.main([]) == 1
    assert events == ['stop']


def test_init_only_does_not_bind_or_start_worker(environment, monkeypatch):
    from web import serve
    web = importlib.import_module('web.app')
    calls = []
    monkeypatch.setattr('waitress.server.create_server', lambda *_a, **_k: pytest.fail('must not bind'))
    monkeypatch.setattr(web, 'initialize_application', lambda **kw: calls.append(kw))
    monkeypatch.setattr(web, 'stop_worker', lambda: None)
    monkeypatch.setattr('reconai.core.logging.configure_logging', lambda: None)
    monkeypatch.setattr(serve.Settings, 'configure', lambda *_a: None)
    assert serve.main(['--init-only']) == 0
    assert calls == [{'with_worker': False}]
