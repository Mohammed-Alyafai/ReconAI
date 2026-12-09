"""Controlled lab must detect TLS trust failure and preserve existing evidence."""
import asyncio
import pytest
from lab import controlled_lab


def test_real_tls_collects_untrusted_certificate():
    result = asyncio.run(controlled_lab.tls_check())
    assert result['passed']
    assert result['evidence']['chain_valid'] is False
    assert result['evidence']['hostname_valid'] is True


def test_existing_output_is_never_overwritten(tmp_path):
    sentinel = tmp_path / 'results.json'
    sentinel.write_text('original', encoding='utf-8')
    with pytest.raises(SystemExit) as exc:
        controlled_lab.main(['--output', str(tmp_path)])
    assert exc.value.code == 2
    assert sentinel.read_text(encoding='utf-8') == 'original'


def test_failed_observation_exits_nonzero_and_records_error(tmp_path, monkeypatch):
    async def broken():
        raise RuntimeError('controlled failure')
    monkeypatch.setattr(controlled_lab, 'run', broken)
    output = tmp_path / 'new'
    assert controlled_lab.main(['--output', str(output)]) == 1
    assert 'controlled failure' in (output / 'results.json').read_text(encoding='utf-8')
