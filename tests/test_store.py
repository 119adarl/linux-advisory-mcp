import json
from pathlib import Path

import pytest

from advisory_mcp.store import Store, StoreError

FIXTURE = Path(__file__).parent / "fixtures" / "errata-sample.json"


@pytest.fixture()
def store():
    s = Store()
    s.load("9", json.loads(FIXTURE.read_text()), "fixture")
    return s


def test_load_indexes_everything(store):
    assert store.status()[0]["advisories"] == 5
    assert store.search("9")["total_matching"] == 5


def test_get_advisory(store):
    a = store.advisory("alsa-2024:4312")
    assert a["severity"] == "Important" and "CVE-2024-6387" in a["cves"]
    assert a["fixed_packages"]["openssh-server"] == "8.7p1-38.el9_4.1"
    with pytest.raises(StoreError):
        store.advisory("ALSA-1999:0001")


def test_find_cve(store):
    hit = store.cve("cve-2024-6387")
    assert hit["found"] and hit["fixes"][0]["advisory"] == "ALSA-2024:4312"
    miss = store.cve("CVE-1999-0001")
    assert not miss["found"] and "does not prove" in miss["note"]


def test_search_filters(store):
    assert [a["id"] for a in store.search("9", package="openssh-server")["advisories"]] == ["ALSA-2024:4312"]
    assert {a["id"] for a in store.search("9", severity="important")["advisories"]} == {"ALSA-2024:4312", "ALSA-2022:7288"}
    assert store.search("9", since="2025-01-01")["total_matching"] == 1
    assert store.search("9", text="php")["total_matching"] == 1
    newest_first = [a["issued"] for a in store.search("9")["advisories"]]
    assert newest_first == sorted(newest_first, reverse=True)


@pytest.mark.parametrize("kw", [{"severity": "spicy"}, {"since": "yesterday"}])
def test_search_rejects_bad_filters(store, kw):
    with pytest.raises(StoreError):
        store.search("9", **kw)


def test_unsynced_or_unknown_release(store):
    with pytest.raises(StoreError, match="sync"):
        store.search("8")
    with pytest.raises(StoreError):
        store.search("7")


def test_check_package_behind_two_fixes(store):
    r = store.check_package("9", "openssl-3.0.1-23.el9_0.x86_64")
    assert r["outstanding_count"] == 2 and r["update_to_at_least"] == "1:3.0.1-43.el9_0"
    libs = store.check_package("9", "openssl-libs-3.0.1-23.el9_0.x86_64")
    assert {a["advisory"] for a in libs["outstanding"]} == {"ALSA-2022:6224", "ALSA-2022:7288"}
    assert libs["outstanding"][0]["severity"] == "Important"  # most severe first


def test_check_package_between_fixes(store):
    r = store.check_package("9", "openssl-libs-3.0.1-41.el9_0.x86_64")
    assert [a["advisory"] for a in r["outstanding"]] == ["ALSA-2022:7288"]


def test_check_package_up_to_date_or_newer(store):
    assert store.check_package("9", "openssl-libs-3.0.1-43.el9_0.x86_64")["outstanding_count"] == 0
    assert store.check_package("9", "openssl-libs-3.0.7-27.el9.x86_64")["outstanding_count"] == 0


def test_release_ordering_is_numeric_not_string(store):
    # "38.el9_4.1" must be newer than "9.el9": a string comparison would say otherwise.
    assert store.check_package("9", "openssh-server-8.7p1-9.el9.x86_64")["outstanding_count"] == 1
    assert store.check_package("9", "openssh-server-8.7p1-38.el9_4.1.x86_64")["outstanding_count"] == 0


def test_lower_epoch_is_older_even_with_higher_version(store):
    assert store.check_package("9", "openssl-0:9.9.9-1.el9.x86_64")["outstanding_count"] == 2


def test_unknown_package_says_so(store):
    r = store.check_package("9", "leftpad-1.0-1.el9.noarch")
    assert r["outstanding_count"] == 0 and r["package_has_advisories"] is False and r["note"]


def test_check_package_bad_input(store):
    with pytest.raises(StoreError, match="rpm -qa"):
        store.check_package("9", "openssl")


def test_check_host(store):
    listing = """
    openssl-libs-3.0.1-23.el9_0.x86_64
    openssh-server-8.7p1-9.el9.x86_64
    openssh-clients-8.7p1-9.el9.x86_64
    bash-5.1.8-6.el9_1.x86_64
    gpg-pubkey-b86b3716-61e69f29
    not a package line
    """
    r = store.check_host("9", listing)
    assert r["packages_checked"] == 4 and r["unparsed_lines"] == ["not a package line"]
    assert r["outstanding_advisories"] == 3
    assert r["by_severity"] == {"Important": 2, "Moderate": 1}
    assert r["advisories"][0]["severity"] == "Important"
    ssh = next(a for a in r["advisories"] if a["advisory"] == "ALSA-2024:4312")
    assert {p["name"] for p in ssh["packages"]} == {"openssh-server", "openssh-clients"}


def test_reload_replaces_not_duplicates(store):
    store.load("9", json.loads(FIXTURE.read_text()), "fixture")
    assert store.search("9")["total_matching"] == 5
    assert store.check_package("9", "openssl-libs-3.0.1-23.el9_0.x86_64")["outstanding_count"] == 2
