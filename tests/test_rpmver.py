import pytest

from advisory_mcp.rpmver import EVR, compare_evr, parse_evr, parse_nevra, rpmvercmp


@pytest.mark.parametrize("a,b,expected", [
    ("1.0", "1.0", 0),
    ("1.0", "2.0", -1),
    ("2.0.1", "2.0", 1),
    ("5.14.0", "5.9.0", 1),            # numeric, not string, comparison
    ("70.el9", "284.el9", -1),
    ("284.30.1.el9_2", "284.11.1.el9_2", 1),
    ("427.13.1.el9_4", "362.8.1.el9_3", 1),
    ("1.0a", "1.0", 1),
    ("1.0", "1.0a", -1),
    ("a", "1", -1),                    # numbers are newer than letters
    ("1.0~rc1", "1.0", -1),            # tilde is a pre-release
    ("1.0~rc1", "1.0~rc2", -1),
    ("1.0^git1", "1.0", 1),            # caret is a post-release snapshot
    ("1.0^git1", "1.0.1", -1),
    ("1.0^git1", "1.0^git2", -1),
    ("1.0~rc1^git1", "1.0~rc1", 1),
    ("1.001", "1.1", 0),               # leading zeros are ignored
    ("1_0", "1.0", 0),                 # separators are equivalent
    ("fc4", "fc.4", 0),
    ("el9_2", "el9_4", -1),
    ("10", "9", 1),
])
def test_rpmvercmp(a, b, expected):
    assert rpmvercmp(a, b) == expected
    assert rpmvercmp(b, a) == -expected


def test_epoch_beats_version():
    assert compare_evr(EVR(1, "1.0", "1"), EVR(0, "9.9", "9")) == 1


def test_unstated_epoch_is_assumed_equal():
    assert compare_evr(EVR(None, "3.0.7", "24.el9"), EVR(1, "3.0.7", "27.el9")) == -1


def test_release_breaks_ties():
    assert compare_evr(EVR(0, "5.14.0", "70.el9"), EVR(0, "5.14.0", "284.el9")) == -1


@pytest.mark.parametrize("line,name,epoch,version,release,arch", [
    ("openssl-3.0.7-24.el9.x86_64", "openssl", None, "3.0.7", "24.el9", "x86_64"),
    ("openssl-1:3.0.7-24.el9.x86_64", "openssl", 1, "3.0.7", "24.el9", "x86_64"),
    ("kernel-rt-debug-kvm-5.14.0-284.30.1.rt14.315.el9_2.x86_64.rpm", "kernel-rt-debug-kvm", None, "5.14.0",
     "284.30.1.rt14.315.el9_2", "x86_64"),
    ("python3-pip-21.2.3-7.el9.noarch", "python3-pip", None, "21.2.3", "7.el9", "noarch"),
    ("glibc-2.34-60.el9", "glibc", None, "2.34", "60.el9", None),
])
def test_parse_nevra(line, name, epoch, version, release, arch):
    pkg = parse_nevra(line)
    assert (pkg.name, pkg.evr.epoch, pkg.evr.version, pkg.evr.release, pkg.arch) == (name, epoch, version, release, arch)


@pytest.mark.parametrize("bad", ["", "openssl", "gpg-pubkey", "-1.0-1"])
def test_parse_nevra_rejects_garbage(bad):
    with pytest.raises(ValueError):
        parse_nevra(bad)


def test_parse_evr():
    assert parse_evr("1:3.0.7-27.el9") == EVR(1, "3.0.7", "27.el9")
    with pytest.raises(ValueError):
        parse_evr("3.0.7")
