"""Selector resolution tests for the operator REPL.

The REPL needs to turn strings like ``0``, ``a3f1``, ``web-01``,
``@prod``, and ``all`` into a list of matching agents. Those branches
are easy to test against a small stub of the live server -- we only
expose the attributes the REPL touches: ``ping_threads``,
``ping_lock``, and ``tags``.
"""

import threading

import pytest

from emeraldeye.tags import TagStore
from emeraldeye.repl import select_agents


class StubState:
    def __init__(self, agent_id, hostname):
        self.agent_id = agent_id
        self.hostname = hostname
        self.metadata = {"id": agent_id, "hostname": hostname}


class StubServer:
    def __init__(self, tag_path):
        self.ping_lock = threading.Lock()
        self.ping_threads = {}
        self.tags = TagStore(tag_path)

    def add(self, addy, agent_id, hostname):
        self.ping_threads[addy] = StubState(agent_id, hostname)


@pytest.fixture
def server(tmp_path):
    s = StubServer(str(tmp_path / "tags.json"))
    s.add(("10.0.0.1", 5001), "a3f1c0de" + "0" * 24, "web-01")
    s.add(("10.0.0.2", 5002), "b4f2d1ef" + "0" * 24, "web-02")
    s.add(("10.0.0.3", 5003), "c5f3e2af" + "0" * 24, "db-01")
    return s


def test_index_selector_uses_listing(server):
    listing = list(server.ping_threads.keys())
    out = select_agents(server, "1", listing)
    assert len(out) == 1
    assert out[0][1].hostname == "web-02"


def test_index_out_of_range(server):
    listing = list(server.ping_threads.keys())
    assert select_agents(server, "99", listing) == []


def test_id_prefix(server):
    out = select_agents(server, "a3f1", [])
    assert len(out) == 1
    assert out[0][1].hostname == "web-01"


def test_id_prefix_too_short_falls_through_to_hostname(server):
    # 3 chars is below the >=4 minimum, so it tries hostname match -> no hit.
    assert select_agents(server, "a3f", []) == []


def test_hostname_match(server):
    out = select_agents(server, "DB-01", [])
    assert len(out) == 1
    assert out[0][1].agent_id.startswith("c5f3e2af")


def test_at_tag_matches_all_with_tag(server):
    server.tags.add(server.ping_threads[("10.0.0.1", 5001)].agent_id, ["prod", "web"])
    server.tags.add(server.ping_threads[("10.0.0.2", 5002)].agent_id, ["prod", "web"])
    server.tags.add(server.ping_threads[("10.0.0.3", 5003)].agent_id, ["prod", "db"])
    out = select_agents(server, "@web", [])
    hostnames = sorted(s.hostname for _, s in out)
    assert hostnames == ["web-01", "web-02"]


def test_all(server):
    out = select_agents(server, "all", [])
    assert len(out) == 3


def test_blank_selector_returns_empty(server):
    assert select_agents(server, "", []) == []
    assert select_agents(server, "   ", []) == []


def test_no_match_returns_empty(server):
    assert select_agents(server, "nonexistent-host", []) == []
    assert select_agents(server, "@unknown-tag", []) == []
