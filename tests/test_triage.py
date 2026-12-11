import pathlib
from triage.triage import triage

LOG = (pathlib.Path(__file__).resolve().parents[1] / "sample" / "auth.log").read_text().splitlines()


def test_finds_the_incident():
    events = triage(LOG)
    text = " ".join(e[2] for e in events)
    assert "SUCCESSFUL password login as bob from 203.0.113.45" in text
    assert "useradd" in text and "curl" in text


def test_every_event_cites_a_real_matching_line():
    for n, t, what in triage(LOG):
        line = LOG[n - 1]
        assert line.startswith(t)
        assert ("203.0.113.45" in line) or ("sudo" in line and "bob" in line)


def test_ordinary_typos_are_not_an_incident():
    staff_only = [l for l in LOG if "203.0.113.45" not in l]
    assert triage(staff_only) == []


def test_threshold():
    few = ["Dec 03 01:00:00 h sshd[1]: Failed password for x from 203.0.113.9 port 1 ssh2"] * 3 + \
          ["Dec 03 01:00:05 h sshd[1]: Accepted password for x from 203.0.113.9 port 1 ssh2"]
    assert triage(few) == []
    assert len(triage(few, threshold=3)) == 2
