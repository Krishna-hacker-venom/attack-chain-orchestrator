"""Lock the target-matching rule used by /candidate-findings and findings-table.sh:
the SAME host matches however the target is written, but distinct ports stay separate."""
from app.services.finding_match import target_authority, targets_match


def test_authority_collapses_scheme_slash_path_and_default_ports():
    for form in ["www.qualified.com", "http://www.qualified.com", "https://www.qualified.com",
                 "www.qualified.com/", "https://www.qualified.com/", "http://www.qualified.com/login",
                 "http://www.qualified.com:80", "https://www.qualified.com:443/"]:
        assert target_authority(form) == "www.qualified.com", form


def test_authority_keeps_explicit_nondefault_port():
    assert target_authority("http://localhost:3000") == "localhost:3000"
    assert target_authority("localhost:3000") == "localhost:3000"
    assert target_authority("http://localhost:3000/#/login") == "localhost:3000"
    assert target_authority("http://127.0.0.1:8899/?q=test") == "127.0.0.1:8899"


def test_authority_is_empty_for_hostless_targets():
    assert target_authority("/home/ubuntu/app/.sast_smoke/vuln.py") == ""
    assert target_authority("") == ""


def test_same_host_matches_every_which_way():
    stored = "https://www.qualified.com"            # as persisted on a finding
    for q in ["www.qualified.com", "http://www.qualified.com", "https://www.qualified.com/",
              "www.qualified.com/", "https://www.qualified.com/pricing"]:
        assert targets_match(q, stored), q
    stored2 = "http://zero.webappsecurity.com/"
    assert targets_match("zero.webappsecurity.com", stored2)
    assert targets_match("http://zero.webappsecurity.com", stored2)


def test_distinct_services_do_not_match():
    assert not targets_match("localhost:3000", "http://localhost:8899")
    assert not targets_match("localhost:3000", "http://127.0.0.1:3000")   # host differs
    assert not targets_match("demo.testfire.net", "https://www.qualified.com")


def test_hostless_target_falls_back_to_string_match():
    p = "/home/ubuntu/app/.sast_smoke/vuln.py"
    assert targets_match(p, p + "/")          # trailing-slash tolerant
    assert targets_match(p, p)
    assert not targets_match(p, "/other/path.py")
