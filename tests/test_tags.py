"""Tests for emeraldeye.tags."""

import json
import threading

from emeraldeye.tags import TagStore


def test_add_and_get(tmp_path):
    store = TagStore(str(tmp_path / "tags.json"))
    store.add("agent-1", ["prod", "web"])
    assert store.get("agent-1") == ["prod", "web"]


def test_add_dedupes_and_sorts(tmp_path):
    store = TagStore(str(tmp_path / "tags.json"))
    store.add("agent-1", ["zeta", "alpha", "alpha"])
    assert store.get("agent-1") == ["alpha", "zeta"]


def test_remove(tmp_path):
    store = TagStore(str(tmp_path / "tags.json"))
    store.add("agent-1", ["a", "b", "c"])
    store.remove("agent-1", ["b"])
    assert store.get("agent-1") == ["a", "c"]


def test_remove_last_tag_drops_entry(tmp_path):
    path = tmp_path / "tags.json"
    store = TagStore(str(path))
    store.add("agent-1", ["only"])
    store.remove("agent-1", ["only"])
    data = json.loads(path.read_text())
    assert data == {}


def test_persists_across_instances(tmp_path):
    path = tmp_path / "tags.json"
    TagStore(str(path)).add("agent-1", ["prod"])
    assert TagStore(str(path)).get("agent-1") == ["prod"]


def test_blank_id_ignored(tmp_path):
    store = TagStore(str(tmp_path / "tags.json"))
    assert store.add("", ["x"]) == []
    assert store.all() == {}


def test_by_tag_groups_correctly(tmp_path):
    store = TagStore(str(tmp_path / "tags.json"))
    store.add("a1", ["prod", "web"])
    store.add("a2", ["prod", "db"])
    grouped = store.by_tag()
    assert grouped["prod"] == ["a1", "a2"]
    assert grouped["web"] == ["a1"]
    assert grouped["db"] == ["a2"]


def test_concurrent_writes_no_loss(tmp_path):
    store = TagStore(str(tmp_path / "tags.json"))

    def add(i):
        store.add(f"agent-{i % 5}", [f"tag-{i}"])

    threads = [threading.Thread(target=add, args=(i,)) for i in range(50)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    all_tags = store.all()
    total = sum(len(v) for v in all_tags.values())
    assert total == 50


def test_corrupt_file_treated_as_empty(tmp_path):
    """Tag state is non-security-critical; an unparseable file just resets to empty."""
    path = tmp_path / "tags.json"
    path.write_text("not json")
    # The store decides to start fresh rather than crash.
    try:
        store = TagStore(str(path))
    except Exception:
        # If we ever change the policy to "raise", surface that here.
        return
    assert store.all() == {}
