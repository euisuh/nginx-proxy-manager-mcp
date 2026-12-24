from unittest.mock import MagicMock
import pytest
from nginx_proxy_manager_mcp.tools.access_lists import AccessListTools


@pytest.fixture
def client():
    return MagicMock()


@pytest.fixture
def tools(client):
    return AccessListTools(client)


def test_list_access_lists(tools, client):
    client.get.return_value = [{"id": 1, "name": "Private"}]
    result = tools.list_access_lists()
    assert result == [{"id": 1, "name": "Private"}]
    client.get.assert_called_once_with("/nginx/access-lists")


def test_get_access_list_expands_rules(tools, client):
    # Without ?expand NPM returns neither items nor clients.
    client.get.return_value = {"id": 2, "name": "Admins", "clients": [], "items": []}
    result = tools.get_access_list(2)
    assert result["name"] == "Admins"
    client.get.assert_called_once_with(
        "/nginx/access-lists/2", params={"expand": "items,clients"},
    )


def test_get_access_list_strips_password_hint(tools, client):
    # NPM masks passwords as "" but adds a hint revealing the first character and length.
    client.get.return_value = {
        "id": 2,
        "items": [{"id": 1, "username": "alice", "password": "", "hint": "s*******"}],
        "clients": [],
    }
    result = tools.get_access_list(2)
    assert result["items"] == [{"id": 1, "username": "alice", "password": ""}]


def test_create_access_list_defaults(tools, client):
    client.post.return_value = {"id": 3, "name": "New List"}
    tools.create_access_list(name="New List")
    payload = client.post.call_args[1]["json"]
    assert payload["name"] == "New List"
    assert payload["clients"] == []
    assert payload["items"] == []
    assert payload["satisfy_any"] is False


def test_create_access_list_with_ip(tools, client):
    client.post.return_value = {"id": 4}
    tools.create_access_list(
        name="Office Only",
        clients=[{"address": "203.0.113.0/24", "directive": "allow"}],
    )
    payload = client.post.call_args[1]["json"]
    assert payload["clients"] == [{"address": "203.0.113.0/24", "directive": "allow"}]


def test_create_access_list_dry_run_does_not_post(tools, client):
    result = tools.create_access_list(
        name="Office Only",
        clients=[{"address": "203.0.113.0/24", "directive": "allow"}],
        dry_run=True,
    )
    assert result["dry_run"] is True
    assert result["method"] == "POST"
    assert result["path"] == "/nginx/access-lists"
    assert result["json"]["name"] == "Office Only"
    assert result["json"]["clients"] == [{"address": "203.0.113.0/24", "directive": "allow"}]
    client.post.assert_not_called()


def test_update_access_list_merges(tools, client):
    client.get.return_value = {"id": 1, "name": "Old", "satisfy_any": False, "pass_auth": False, "clients": [], "items": []}
    client.put.return_value = {"id": 1, "name": "New"}
    tools.update_access_list(1, name="New")
    put_payload = client.put.call_args[1]["json"]
    assert put_payload["name"] == "New"
    assert put_payload["satisfy_any"] is False
    client.get.assert_called_once_with("/nginx/access-lists/1")


def test_update_access_list_dry_run_merges_without_put(tools, client):
    client.get.return_value = {"id": 1, "name": "Old", "satisfy_any": False, "pass_auth": False, "clients": [], "items": []}
    result = tools.update_access_list(1, name="New", dry_run=True)
    assert result["dry_run"] is True
    assert result["method"] == "PUT"
    assert result["path"] == "/nginx/access-lists/1"
    assert result["json"]["name"] == "New"
    assert result["json"]["satisfy_any"] is False
    client.get.assert_called_once_with("/nginx/access-lists/1")
    client.put.assert_not_called()


def test_delete_access_list(tools, client):
    client.delete.return_value = True
    tools.delete_access_list(7)
    client.delete.assert_called_once_with("/nginx/access-lists/7")


def test_delete_access_list_dry_run_does_not_delete(tools, client):
    result = tools.delete_access_list(7, dry_run=True)
    assert result == {"dry_run": True, "method": "DELETE", "path": "/nginx/access-lists/7"}
    client.delete.assert_not_called()



def test_concurrent_updates_do_not_restore_removed_rules():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from nginx_proxy_manager_mcp.tools.access_lists import AccessListTools

    first_write = Event()
    finish_write = Event()
    second_started = Event()
    second_read = Event()
    stored = {"name": "old", "items": [], "clients": [{"address": "10.0.0.0/8", "directive": "allow"}]}
    client = MagicMock()

    def get(path):
        if first_write.is_set():
            second_read.set()
        return stored.copy()

    def put(path, *, json):
        if not first_write.is_set():
            first_write.set()
            assert finish_write.wait(3)
        stored.update(json)
        return stored.copy()

    client.get.side_effect = get
    client.put.side_effect = put

    def rename():
        second_started.set()
        AccessListTools(client).update_access_list(1, name="new")

    with ThreadPoolExecutor(max_workers=2) as executor:
        removing = executor.submit(AccessListTools(client).update_access_list, 1, clients=[])
        try:
            assert first_write.wait(3)
            renaming = executor.submit(rename)
            assert second_started.wait(3)
            assert not second_read.wait(0.1)
        finally:
            finish_write.set()
        removing.result()
        renaming.result()

    assert stored == {"name": "new", "items": [], "clients": []}


def test_create_access_list_filters_entry_fields(tools, client):
    tools.create_access_list(
        "Private",
        clients=[{"directive": "allow", "address": "127.0.0.1", "id": 1}],
        items=[{"username": "alice", "password": "test", "hint": "t***"}],
    )
    payload = client.post.call_args.kwargs["json"]
    assert payload["clients"] == [{"directive": "allow", "address": "127.0.0.1"}]
    assert payload["items"] == [{"username": "alice", "password": "test"}]


def test_create_access_list_rejects_blank_name(tools, client):
    with pytest.raises(ValueError, match="name must be non-empty"):
        tools.create_access_list("  ")
    client.post.assert_not_called()


def test_delete_access_list_blocked_when_in_use(tools, client):
    client.get.return_value = [{"id": 1, "access_list_id": 7}, {"id": 2, "access_list_id": 0}]
    result = tools.delete_access_list(7)
    assert result == {"ok": False, "used_by": [{"type": "proxy_host", "id": 1}], "error": result["error"]}
    client.get.assert_called_once_with("/nginx/proxy-hosts")
    client.delete.assert_not_called()
    client.delete.return_value = True
    assert tools.delete_access_list(7, force=True) is True
