import json
import urllib.error

import pytest

from advisory_mcp import cli, store


@pytest.fixture(autouse=True)
def data_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("ADVISORY_MCP_DIR", str(tmp_path))


def test_status_before_any_sync_says_what_to_do(capsys):
    assert cli.main(["status"]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out) == [] and "linux-advisory-mcp sync" in err


@pytest.mark.parametrize("failure", [
    urllib.error.URLError("nodename nor servname provided, or not known"),
    TimeoutError("timed out"),
    urllib.error.HTTPError("https://errata.almalinux.org/9/errata.json", 503, "Service Unavailable", None, None),
])
def test_sync_network_failure_is_one_line_not_a_traceback(monkeypatch, capsys, failure):
    def refuse(*args, **kwargs):
        raise failure

    monkeypatch.setattr(store.urllib.request, "urlopen", refuse)
    assert cli.main(["sync", "--release", "9"]) == 1
    out, err = capsys.readouterr()
    assert out == "" and len(err.strip().splitlines()) == 1
    assert "could not download https://errata.almalinux.org/9/errata.json" in err
    assert cli.main(["status"]) == 0 and json.loads(capsys.readouterr().out) == []
