"""User accounts, unique usernames, devices and cross-device sync tests."""
import base64
import json
import time

import httpx
import pytest

from proxgate import __main__ as main
from proxgate import accounts, local_gui, local_probe, panel
from proxgate.store import Store


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def test_accounts_validation_and_password_hash():
    assert accounts.validate_username("  User_One-2.0  ") == "User_One-2.0"
    assert accounts.username_key("User_One") == "user_one"
    for bad in ("ab", "a" * 33, "has space", "بدون@", "-start", ""):
        with pytest.raises(accounts.AccountError):
            accounts.validate_username(bad)
    assert accounts.validate_username("کاربر_ایران") == "کاربر_ایران"
    with pytest.raises(accounts.AccountError):
        accounts.validate_password("short")
    with pytest.raises(accounts.AccountError):
        accounts.validate_password("      ")
    h1, s1, it1 = accounts.hash_password("secret-pass")
    h2, s2, _ = accounts.hash_password("secret-pass")
    h3, s3, _ = accounts.hash_password("secret-pass", salt=bytes.fromhex(s1), iterations=it1)
    assert h1 == h3 and s1 == s3 and it1 >= 100_000
    assert s1 != s2 and h1 != h2       # random salt per password
    assert accounts.verify_password("secret-pass", h1, s1, it1) is True
    assert accounts.verify_password("wrong-pass", h1, s1, it1) is False
    assert accounts.verify_password("secret-pass", "zz", s1, it1) is False
    assert accounts.normalize_device_id("my phone!") == accounts.normalize_device_id("my phone!")
    assert accounts.normalize_device_id("my phone!").startswith("dev-")
    assert accounts.normalize_device_id("phone-1") == "phone-1"
    assert accounts.default_username().startswith("user-")


def test_identity_file_default_username_and_persistence(tmp_path):
    ident = accounts.load_identity(str(tmp_path))
    assert ident["guest_username"].startswith("user-")
    assert ident["device_id"].startswith("dev-")
    assert accounts.active_username(ident) == ident["guest_username"]
    ident["account_username"] = "ali"
    ident["account_token"] = "tok"
    ident["account_server"] = "https://panel.example/proxgate"
    accounts.save_identity(str(tmp_path), ident)
    loaded = accounts.load_identity(str(tmp_path))
    assert loaded["guest_username"] == ident["guest_username"]
    assert loaded["account_server"] == "https://panel.example/proxgate"
    assert accounts.active_username(loaded) == "ali"
    assert accounts.identity_path(str(tmp_path)).endswith("identity.json")


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------

def test_store_profile_keeps_username_separate_from_device_name(tmp_path):
    path = str(tmp_path / "status.json")
    store = Store(path)
    store.record_local_results(
        "user-sync", [{"tag": "s1", "ok": True, "connected": True,
                       "speed_mbps": 4.2, "raw": "vless://s@1.1.1.1:443#s"}],
        "wifi", device_id="dev-1", device_name="Laptop", username="user-sync")
    rows = store.local_clients()
    row = next(r for r in rows if r["key"] == "user-sync::wifi")
    assert row["client"] == "user-sync"
    assert row["username"] == "user-sync"
    assert row["device_name"] == "Laptop"
    # legacy profile rows whose ``client`` was overwritten with the device
    # name must still resolve by username / profile-key prefix.
    store._state["local_clients"]["user-sync::wifi"]["client"] = "Laptop"
    assert "s1" in store.local_results("user-sync")
    reloaded = Store(path)
    assert "s1" in reloaded.local_results("user-sync", "wifi")
    assert reloaded.local_clients()[0]["client"] == "user-sync" or any(
        r["key"] == "user-sync::wifi" for r in reloaded.local_clients())


def test_store_guest_default_username_rename_and_uniqueness(tmp_path):
    path = str(tmp_path / "status.json")
    store = Store(path)
    alice = store.ensure_guest("user-alice", "pc-1", "Laptop", "wifi", issue_token=True)
    assert alice["username"] == "user-alice" and alice["is_registered"] is False
    assert alice.get("guest_token")
    assert store.username_available("user-alice") is False
    assert store.username_available("USER-ALICE") is False       # case-insensitive
    assert store.username_available("user-bob") is True
    assert store.ensure_guest("user-alice", "pc-1", "Laptop", "wifi")["id"] == alice["id"]
    store.record_local_results(
        "user-alice", [{"tag": "t1", "ok": True, "connected": True}], "wifi",
        device_id="pc-1", device_name="Laptop", username="user-alice")
    with pytest.raises(accounts.AuthError):
        store.rename_guest("user-alice", "user-bob", "pc-1", "Laptop", "wifi")
    renamed = store.rename_guest("user-alice", "user-bob", "pc-1", "Laptop", "wifi",
                                 guest_token=alice["guest_token"])
    assert renamed["username"] == "user-bob"
    assert store.username_available("user-alice") is True
    assert store.username_available("user-bob") is False
    # profile key follows the new unique username
    assert "t1" in store.local_results("user-bob", "wifi")
    assert store.local_results("user-alice", "wifi") == {}
    reloaded = Store(path)
    assert reloaded.find_user("user-bob")["username"] == "user-bob"
    assert "t1" in reloaded.local_results("user-bob", "wifi")
    # ensure_guest on an existing guest is idempotent (not an error)
    assert reloaded.ensure_guest("user-bob", "pc-1", "Laptop")["id"] == renamed["id"]
    # but renaming a guest onto an existing (registered) account is rejected
    reloaded.register_user("registered-1", "pass-1234", "pc-2", "PC2", "wifi")
    with pytest.raises(accounts.UsernameTaken):
        reloaded.ensure_guest("REGISTERED-1", "pc-3", "PC3", "wifi")
    with pytest.raises(accounts.UsernameTaken):
        reloaded.rename_guest("user-bob", "registered-1", "pc-1", "Laptop", "wifi",
                              guest_token=alice["guest_token"])


def test_store_register_upgrade_login_sessions_and_password(tmp_path):
    store = Store(str(tmp_path / "status.json"))
    guest = store.ensure_guest("user-cara", "pc", "Desktop", "wifi", issue_token=True)
    store.record_local_results("user-cara", [{"tag": "t1", "ok": True}], "wifi")
    with pytest.raises(accounts.AuthError):
        store.register_user("user-cara", "pass-1234", "pc", "Desktop", "wifi")
    reg = store.register_user("user-cara", "pass-1234", "pc", "Desktop", "wifi",
                              guest_token=guest["guest_token"])
    assert reg["id"] == guest["id"] and reg["is_registered"] is True
    assert store.find_user("USER-CARA")["is_registered"] is True
    # profile data from guest stays attached to the upgraded account
    assert "t1" in store.local_results("user-cara", "wifi")
    with pytest.raises(accounts.UsernameTaken):
        store.register_user("User-Cara", "another1", "x", "X", "wifi")
    with pytest.raises(accounts.AuthError):
        store.verify_user_password("user-cara", "wrong-pass")
    user = store.verify_user_password("user-cara", "pass-1234")
    assert user["username"] == "user-cara"
    s1 = store.create_session(user["id"], "pc")
    s2 = store.create_session(user["id"], "phone")
    assert store.authenticate_token(s1["token"])["username"] == "user-cara"
    assert store.authenticate_token(s1["token"])["session_device_id"] == "pc"
    assert store.authenticate_token("garbage") is None
    store.change_password(user["id"], "pass-1234", "new-pass-9")
    with pytest.raises(accounts.AuthError):
        store.verify_user_password("user-cara", "pass-1234")
    assert store.verify_user_password("user-cara", "new-pass-9")["id"] == user["id"]
    # changing the password revokes every existing session token
    assert store.authenticate_token(s1["token"]) is None
    assert store.authenticate_token(s2["token"]) is None
    assert store.logout_token(s1["token"]) is False
    s3 = store.create_session(user["id"], "phone")
    # keep_token preserves only the caller's own session
    store.change_password(user["id"], "new-pass-9", "third-pass-1",
                          keep_token=s3["token"])
    assert store.authenticate_token(s3["token"])["id"] == user["id"]
    # expired session rejected
    with store._lock:
        with store._db:
            store._db.execute(
                "UPDATE user_sessions SET expires_at = ? WHERE token_hash = ?",
                (time.time() - 5, accounts.token_hash(s3["token"])))
    assert store.authenticate_token(s3["token"]) is None


def test_store_devices_and_cross_device_shared_profile(tmp_path):
    path = str(tmp_path / "status.json")
    store = Store(path)
    user = store.register_user("user-dara", "pass-1234", "pc-1", "Laptop", "wifi")
    sess_pc = store.create_session(user["id"], "pc-1")
    # PC records results in the account profile
    store.record_local_results(
        "user-dara", [
            {"tag": "pc-ok", "ok": True, "connected": True, "speed_mbps": 4.0,
             "raw": "vless://pc@1.1.1.1:443#pc"},
            {"tag": "pc-fail", "ok": False},
        ], "wifi", user_id=user["id"], device_id="pc-1",
        device_name="Laptop", username="user-dara")
    # Phone logs in (new device added), reads the same shared list
    device = store.add_device(user["id"], "phone-1", "Phone", "irancell")
    assert device["device_id"] == "phone-1"
    sess_phone = store.create_session(user["id"], "phone-1")
    assert store.authenticate_token(sess_phone["token"])["session_device_id"] == "phone-1"
    shared = store.local_results("user-dara", "wifi")
    assert set(shared) == {"pc-ok", "pc-fail"}
    # Phone tests another config on a phone network; it is stored under the same account
    store.record_local_results(
        "user-dara", [
            {"tag": "phone-ok", "ok": True, "connected": True, "speed_mbps": 7.5,
             "raw": "vless://phone@2.2.2.2:443#phone"},
        ], "irancell", user_id=user["id"], device_id="phone-1",
        device_name="Phone", username="user-dara")
    devices = store.list_devices(user["id"])
    by_id = {d["device_id"]: d for d in devices}
    assert set(by_id) == {"pc-1", "phone-1"}
    assert by_id["phone-1"]["device_name"] == "Phone"
    assert by_id["phone-1"]["networks"] == ["irancell"]
    assert by_id["pc-1"]["counts"]["connected"] == 1
    # rename + remove device metadata; results are preserved
    renamed = store.rename_device(user["id"], "phone-1", "My Phone")
    assert renamed["device_name"] == "My Phone"
    assert store.remove_device(user["id"], "phone-1") is True
    assert [d["device_id"] for d in store.list_devices(user["id"])] == ["pc-1"]
    assert "phone-ok" in store.local_results("user-dara", "irancell")
    # admin user listing includes registered/guest and devices
    guest = store.ensure_guest("user-guest", "g-1", "GuestPC", "wifi")
    users = store.list_users()
    names = {u["username"]: u for u in users}
    assert names["user-dara"]["is_registered"] is True
    assert names["user-dara"]["devices"][0]["device_id"] == "pc-1"
    assert names["user-guest"]["is_registered"] is False
    assert "user-cara" not in names and guest["id"] > 0
    # persistence across reopen
    store2 = Store(path)
    assert store2.authenticate_token(sess_pc["token"])["username"] == "user-dara"
    assert "phone-ok" in store2.local_results("user-dara", "irancell")
    assert store2.username_available("user-dara") is False


def test_store_rename_registered_user_migrates_profiles_and_keeps_sessions(tmp_path):
    store = Store(str(tmp_path / "status.json"))
    user = store.register_user("old-name", "pass-1234", "pc", "PC", "wifi")
    store.record_local_results("old-name", [{"tag": "a", "ok": True, "connected": True}],
                               "wifi", user_id=user["id"], device_id="pc",
                               device_name="PC", username="old-name")
    sess = store.create_session(user["id"], "pc")
    store.ensure_guest("taken-name", "x", "X", "wifi")
    with pytest.raises(accounts.UsernameTaken):
        store.rename_user(user["id"], "TAKEN-NAME")
    updated = store.rename_user(user["id"], "new-name")
    assert updated["username"] == "new-name"
    assert store.username_available("old-name") is True
    assert store.authenticate_token(sess["token"])["username"] == "new-name"
    assert "a" in store.local_results("new-name", "wifi")
    assert store.local_results("old-name", "wifi") == {}
    with pytest.raises(accounts.AccountError):
        store.rename_guest("new-name", "something", "pc", "PC", "wifi")
    assert store.find_user("new-name")["is_registered"] is True


# ---------------------------------------------------------------------------
# Panel HTTP API
# ---------------------------------------------------------------------------

class FakeCore:
    def __init__(self, path):
        self.binary = "fake-core"
        self.config_path = str(path)
        self.proc = None

    def running(self):
        return True


@pytest.fixture
def acct_panel(tmp_path):
    config_path = tmp_path / "sources.yaml"
    main.write_config(config_path, {
        "sources": [{"name": "s1", "url": "https://example.com/sub.txt"}],
        "config_path": str(tmp_path / "singbox.json"),
        "xray_config_path": str(tmp_path / "xray.json"),
        "max_test": 50, "max_proxies": 5, "concurrency": 4,
        "timeout_s": 3.0, "refresh_minutes": 10,
    })
    store = Store(str(tmp_path / "state.db"))
    controller = panel.PanelController(
        config_path=str(config_path), store=store,
        singbox=FakeCore(tmp_path / "singbox.json"),
        xray=FakeCore(tmp_path / "xray.json"), loop=None,
        started_at=time.time() - 10, refresh_cb=lambda: None, restart_cb=None,
        read_config=main.read_config, write_config=main.write_config,
        validate_config=main.validate_config, health_hint_cb=lambda _s: None,
        initial_settings=main.read_config(str(config_path)),
        probe_token="tok-accounts", public_url="https://example.test/proxgate",
    )
    # Provide a real config cycle so panel candidate pools exist.
    settings = controller._settings()
    settings["test_url"] = "https://example.test/204"
    server = panel.start_panel(controller, host="127.0.0.1", port=0,
                               username="admin", password="s3cret",
                               probe_token="tok-accounts")
    base = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        yield controller, base, store
    finally:
        server.shutdown()
        server.server_close()


def _probe_headers(token="tok-accounts", user_token=""):
    headers = {"X-Probe-Token": token, "X-Requested-With": "proxgate-panel"}
    if user_token:
        headers["X-User-Token"] = user_token
    return headers


def _admin():
    raw = base64.b64encode(b"admin:s3cret").decode()
    return {"Authorization": "Basic " + raw, "X-Requested-With": "proxgate-panel"}


def _post(client, base, path, body, headers):
    res = client.post(base + path, json=body, headers=headers)
    return res


def test_panel_account_register_login_sync_and_isolation(acct_panel):
    controller, base, store = acct_panel
    with httpx.Client() as client:
        # public account page and link
        page = client.get(base + "/local-client/account/")
        assert page.status_code == 200
        for needle in ("حساب کاربری و همگام‌سازی", "btnLogin", "btnRegister",
                       "X-User-Token", "filterNetwork", "/api/local/account"):
            assert needle in page.text, needle
        lc = client.get(base + "/local-client/")
        assert lc.status_code == 200 and "local-client/account/" in lc.text
        # probe token required for guest/register/login
        assert client.post(base + "/api/local/account/guest",
                           json={"username": "user-1", "network": "wifi"}).status_code == 401
        # guest identity default
        r = client.post(base + "/api/local/account/guest",
                        json={"username": "user-1", "device_id": "pc-1",
                              "device_name": "Laptop", "network": "wifi"},
                        headers=_probe_headers())
        assert r.status_code == 200
        guest = r.json()
        assert guest["user"]["username"] == "user-1" and guest["registered"] is False
        guest_token = guest["guest_token"]
        assert guest_token
        avail = client.get(base + "/api/local/account/available?username=user-1",
                           headers=_probe_headers())
        assert avail.json()["available"] is False
        avail2 = client.get(base + "/api/local/account/available?username=user-new",
                            headers=_probe_headers())
        assert avail2.json()["available"] is True
        # guest can record test results with probe token
        r = client.post(base + "/api/local/results", headers=_probe_headers(),
                        json={"client": "user-1", "network": "wifi",
                              "device_id": "pc-1", "device_name": "Laptop",
                              "results": [{"tag": "guest-ok", "ok": True, "connected": True,
                                           "raw": "vless://g@1.1.1.1:443#g"}]})
        assert r.status_code == 200 and r.json()["stored"] == 1
        # register that guest username with a password (upgrade, keeps guest results)
        r = client.post(base + "/api/local/account/register", headers=_probe_headers(),
                        json={"username": "user-1", "password": "apple-1234",
                              "guest_token": guest_token,
                              "device_id": "pc-1", "device_name": "Laptop",
                              "network": "wifi"})
        assert r.status_code == 200, r.text
        reg = r.json()
        pc_token = reg["token"]
        assert reg["registered"] is True and reg["user"]["username"] == "user-1"
        # duplicate username rejected even with different case
        r = client.post(base + "/api/local/account/register", headers=_probe_headers(),
                        json={"username": "USER-1", "password": "other-1234",
                              "device_id": "x", "device_name": "X", "network": "wifi"})
        assert r.status_code == 409
        # login wrong password rejected
        r = client.post(base + "/api/local/account/login", headers=_probe_headers(),
                        json={"username": "user-1", "password": "wrong-1234",
                              "device_id": "phone-1", "device_name": "Phone"})
        assert r.status_code == 401
        # phone logs in with same account, separate device id/name
        r = client.post(base + "/api/local/account/login", headers=_probe_headers(),
                        json={"username": "User-1", "password": "apple-1234",
                              "device_id": "phone-1", "device_name": "Phone",
                              "network": "irancell"})
        assert r.status_code == 200, r.text
        phone_token = r.json()["token"]
        assert r.json()["registered"] is True
        # registered profile is not readable/writable with only the public probe token
        r = client.get(base + "/api/local/results?client=user-1&network=wifi",
                       headers=_probe_headers())
        assert r.status_code == 401
        r = client.post(base + "/api/local/results", headers=_probe_headers(),
                        json={"client": "user-1", "network": "wifi",
                              "results": [{"tag": "hack", "ok": True}]})
        assert r.status_code == 401
        r = client.get(base + "/api/local/candidates?client=user-1&network=wifi",
                       headers=_probe_headers())
        assert r.status_code == 401
        r = client.get(base + "/api/local/candidates?client=user-1&network=wifi",
                       headers=_probe_headers(user_token=pc_token))
        assert r.status_code == 200
        r = client.get(base + "/api/local/candidates?client=user-1&network=wifi",
                       headers=_admin())
        assert r.status_code == 200
        # account token cannot request another client's profile
        r = client.get(base + "/api/local/candidates?client=another-user&network=wifi",
                       headers=_probe_headers(user_token=pc_token))
        assert r.status_code == 401
        # PC posts a new successful result with its session token
        r = client.post(base + "/api/local/results",
                        headers=_probe_headers(user_token=pc_token),
                        json={"client": "user-1", "network": "wifi",
                              "results": [{"tag": "pc-ok", "ok": True, "connected": True,
                                           "fast": True, "google_ok": True,
                                           "speed_mbps": 5.2,
                                           "raw": "vless://pc@2.2.2.2:443#pc"}]})
        assert r.status_code == 200, r.text
        assert r.json()["account"] is True and r.json()["device_id"] == "pc-1"
        # Phone uploads a result that was tested on the phone network
        r = client.post(base + "/api/local/results",
                        headers=_probe_headers(user_token=phone_token),
                        json={"client": "user-1", "network": "irancell",
                              "device_id": "phone-1", "device_name": "Phone",
                              "results": [{"tag": "phone-ok", "ok": True, "connected": True,
                                           "speed_mbps": 9.1,
                                           "raw": "vless://phone@3.3.3.3:443#phone"}]})
        assert r.status_code == 200, r.text
        # Phone/account results include configs from both devices and networks
        r = client.get(base + "/api/local/account/results?only=success",
                       headers=_probe_headers(user_token=phone_token))
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["account"] is True and data["user"]["username"] == "user-1"
        assert data["network"] == "all"
        tags = {x["tag"] for x in data["results"]}
        assert {"pc-ok", "phone-ok", "guest-ok"} <= tags
        # network filter returns only that network's synced configs
        r_wifi = client.get(base + "/api/local/account/results?network=wifi",
                            headers=_probe_headers(user_token=phone_token)).json()
        assert {x["tag"] for x in r_wifi["results"]} == {"pc-ok", "guest-ok"}
        devices = client.get(base + "/api/local/account/devices",
                             headers=_probe_headers(user_token=pc_token)).json()
        dev_ids = {d["device_id"] for d in devices["devices"]}
        assert {"pc-1", "phone-1"} <= dev_ids
        # account token can export across all networks (deduplicated)
        r = client.get(base + "/api/local/account/export?category=success&format=plain",
                       headers=_probe_headers(user_token=pc_token))
        assert r.status_code == 200
        content = r.json()["content"]
        assert "vless://pc@2.2.2.2:443#pc" in content
        assert "vless://phone@3.3.3.3:443#phone" in content
        # local results endpoints accept the account token (client forced to own username)
        r_own = client.get(base + "/api/local/results?client=user-1&network=wifi",
                           headers=_probe_headers(user_token=phone_token))
        assert r_own.status_code == 200
        assert any(x["tag"] == "pc-ok" for x in r_own.json()["results"])
        # without an explicit network the account's own profile still resolves
        # even though device_name ("Laptop"/"Phone") is stored separately
        r_any_net = client.get(base + "/api/local/results?client=user-1",
                               headers=_probe_headers(user_token=phone_token))
        assert r_any_net.status_code == 200
        assert {x["tag"] for x in r_any_net.json()["results"]} & {
            "pc-ok", "phone-ok", "guest-ok"}
        # an account token cannot read another user's profile via client override
        r_other = client.get(base + "/api/local/results?client=someone-else&network=wifi",
                             headers=_probe_headers(user_token=phone_token))
        assert r_other.status_code == 401
        # device rename + change password + rename account
        r = client.post(base + "/api/local/account/device/rename",
                        headers=_probe_headers(user_token=pc_token),
                        json={"device_id": "phone-1", "device_name": "My Phone"})
        assert r.status_code == 200
        assert any(d["device_name"] == "My Phone" for d in r.json()["devices"])
        r = client.post(base + "/api/local/account/password",
                        headers=_probe_headers(user_token=pc_token),
                        json={"old_password": "apple-1234", "new_password": "banana-5678"})
        assert r.status_code == 200
        # the caller's own session survives, the phone session is revoked
        assert client.get(base + "/api/local/account/me",
                          headers=_probe_headers(user_token=pc_token)).status_code == 200
        assert client.get(base + "/api/local/account/me",
                          headers=_probe_headers(user_token=phone_token)).status_code == 401
        r = client.post(base + "/api/local/account/login", headers=_probe_headers(),
                        json={"username": "user-1", "password": "banana-5678",
                              "device_id": "pc-2", "device_name": "Second PC"})
        assert r.status_code == 200
        fresh_token = r.json()["token"]
        r = client.post(base + "/api/local/account/rename",
                        headers=_probe_headers(user_token=pc_token),
                        json={"username": "user-renamed"})
        assert r.status_code == 200 and r.json()["user"]["username"] == "user-renamed"
        # old profile migrated to new username; existing token follows rename
        r = client.get(base + "/api/local/account/results?network=wifi",
                       headers=_probe_headers(user_token=pc_token))
        assert r.status_code == 200
        assert any(x["tag"] == "pc-ok" for x in r.json()["results"])
        assert r.json()["user"]["username"] == "user-renamed"
        # guest rename requires the guest token and enforces uniqueness
        g1 = client.post(base + "/api/local/account/guest", headers=_probe_headers(),
                         json={"username": "guest-one", "device_id": "g1",
                               "device_name": "G1", "network": "wifi"}).json()
        g1_token = g1["guest_token"]
        assert g1_token
        # without the guest token the rename is rejected
        r = client.post(base + "/api/local/account/guest/rename", headers=_probe_headers(),
                        json={"old_username": "guest-one", "new_username": "guest-two",
                              "device_id": "g1", "device_name": "G1", "network": "wifi"})
        assert r.status_code == 401
        r = client.post(base + "/api/local/account/guest/rename", headers=_probe_headers(),
                        json={"old_username": "guest-one", "new_username": "USER-RENAMED",
                              "guest_token": g1_token,
                              "device_id": "g1", "device_name": "G1", "network": "wifi"})
        assert r.status_code == 409
        r = client.post(base + "/api/local/account/guest/rename", headers=_probe_headers(),
                        json={"old_username": "guest-one", "new_username": "guest-two",
                              "guest_token": g1_token,
                              "device_id": "g1", "device_name": "G1", "network": "wifi"})
        assert r.status_code == 200 and r.json()["user"]["username"] == "guest-two"
        # logout invalidates the token
        r = client.post(base + "/api/local/account/logout",
                        headers=_probe_headers(user_token=fresh_token), json={})
        assert r.status_code == 200
        r = client.get(base + "/api/local/account/me",
                       headers=_probe_headers(user_token=fresh_token))
        assert r.status_code == 401
        # admin users view lists registered and guest users with devices
        r = client.get(base + "/api/users", headers=_admin())
        assert r.status_code == 200
        users = {u["username"]: u for u in r.json()["users"]}
        assert users["user-renamed"]["is_registered"] is True
        assert users["guest-two"]["is_registered"] is False
        assert r.json()["counts"]["registered"] >= 1
        # admin can inspect local results of any registered user
        r = client.get(base + "/api/local/results?client=user-renamed&network=wifi",
                       headers=_admin())
        assert r.status_code == 200 and r.json()["results"]


def test_panel_guest_rename_and_public_page_no_auth(acct_panel):
    controller, base, store = acct_panel
    with httpx.Client() as client:
        # public assets/config require no auth
        cfg = client.get(base + "/local-client/config.json")
        assert cfg.status_code == 200 and cfg.json()["probe_token"] == "tok-accounts"
        # account endpoints require a probe token or user token
        assert client.post(base + "/api/local/account/register",
                           json={"username": "x-user", "password": "pass-1234"}).status_code == 401
        assert client.get(base + "/api/local/account/available?username=x-user").status_code == 401
        assert client.get(base + "/api/local/account/me").status_code == 401
        # admin basic auth works for local endpoints too
        r = client.get(base + "/api/local/results", headers=_admin())
        assert r.status_code == 200


# ---------------------------------------------------------------------------
# CLI agent / Windows GUI integration helpers
# ---------------------------------------------------------------------------

def test_local_probe_headers_identity_file_and_guest_api(acct_panel):
    controller, base, store = acct_panel
    headers = local_probe.auth_headers("admin", "", token="tok-accounts", user_token="utok-1")
    assert headers["X-Probe-Token"] == "tok-accounts"
    assert headers["X-User-Token"] == "utok-1"
    headers2 = local_probe.auth_headers("admin", "pw", token="")
    assert headers2["Authorization"].startswith("Basic ") and "X-User-Token" not in headers2
    ident1 = local_probe.local_identity(str(tmp_path := __import__("tempfile").mkdtemp()))
    ident2 = local_probe.local_identity(str(tmp_path))
    assert ident1["guest_username"].startswith("user-")
    assert ident1["guest_username"] == ident2["guest_username"]
    assert ident1["device_id"] == ident2["device_id"]
    # local probe agent can create its guest identity and query results over HTTP
    res = local_probe.api_request(
        base, "/api/local/account/guest", user="admin", password="",
        token="tok-accounts", timeout=10, method="POST",
        body={"username": ident1["guest_username"], "device_id": ident1["device_id"],
              "device_name": ident1["device_name"], "network": "wifi"})
    assert res["ok"] is True and res["user"]["username"] == ident1["guest_username"]
    assert res.get("guest_token")
    r = local_probe.api_request(
        base, "/api/local/results?client=%s&network=wifi" % ident1["guest_username"],
        user="admin", password="", token="tok-accounts", timeout=10)
    assert r["ok"] is True
    # account token can be sent via api_request
    account = local_probe.api_request(
        base, "/api/local/account/register", user="admin", password="",
        token="tok-accounts", timeout=10, method="POST",
        body={"username": ident1["guest_username"], "password": "probe-pass-1",
              "guest_token": res["guest_token"],
              "device_id": ident1["device_id"], "device_name": ident1["device_name"],
              "network": "wifi"})
    token = account["token"]
    me = local_probe.api_request(
        base, "/api/local/account/me", user="admin", password="",
        token="tok-accounts", timeout=10, user_token=token)
    assert me["user"]["username"] == ident1["guest_username"]
    assert me["devices"][0]["device_id"] == ident1["device_id"]


def test_parse_start_request_account_fields_and_unique_username_validation():
    params, creds = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "tok", "network": "wifi",
        "username": "  User_Pro  ", "device_id": "pc-dev-1", "device_name": "Laptop",
        "account_token": "acct-session-tok",
    })
    assert params["client"] == "User_Pro" and params["username"] == "User_Pro"
    assert params["device_id"] == "pc-dev-1" and params["device_name"] == "Laptop"
    assert creds["account_token"] == "acct-session-tok"
    # legacy --client is still treated as the username when username is absent
    params2, _ = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "tok", "network": "wifi",
        "client": "legacy-user"})
    assert params2["client"] == "legacy-user"
    for bad in ("ab", "bad name", "x" * 40, "@bad"):
        with pytest.raises(ValueError):
            local_gui.parse_start_request({
                "server": "https://panel.test/proxgate", "token": "tok",
                "network": "wifi", "username": bad})


def test_local_gui_account_endpoints_against_panel(acct_panel, tmp_path, monkeypatch):
    controller, base, store = acct_panel
    monkeypatch.setattr(local_gui, "_public_proxy_token", lambda server: "tok-accounts")
    data_dir = tmp_path / "gui-data"
    data_dir.mkdir()
    ident = accounts.load_identity(str(data_dir))
    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server=base, default_client=accounts.active_username(ident),
        runtime_info={"mode": "custom", "mode_label": "تست", "data_dir": str(data_dir),
                      "version": "test"},
        identity=ident)
    port = server.server_address[1]
    thread = __import__("threading").Thread(target=server.serve_forever, daemon=True)
    thread.start()
    gui = "http://127.0.0.1:%d" % port
    try:
        with httpx.Client(base_url=gui) as client:
            page = client.get("/").text
            for needle in ("accountCard", "btnAccountRegister", "btnAccountLogin",
                           "btnChangeUsername", "accountPassword", "device_name"):
                assert needle in page, needle
            st = client.get("/api/identity").json()
            assert st["username"] == ident["guest_username"] and st["logged_in"] is False
            # register the default username with a password -> token saved server-side
            r = client.post("/api/account/register", json={
                "username": ident["guest_username"], "password": "gui-pass-123",
                "network": "wifi"})
            assert r.status_code == 200, r.text
            assert r.json()["identity"]["logged_in"] is True
            status = client.get("/api/account/status").json()
            assert status["logged_in"] is True
            assert any(d["device_id"] == ident["device_id"] for d in status["devices"])
            # duplicate registration of an already-taken username is rejected (409)
            r = client.post("/api/account/register", json={
                "username": ident["guest_username"], "password": "gui-pass-123",
                "network": "wifi"})
            assert r.status_code == 409
            # change username of logged-in account; DB uniqueness checked via panel
            new_name = "gui-renamed"
            r = client.post("/api/identity/username", json={
                "username": new_name, "network": "wifi"})
            assert r.status_code == 200, r.text
            assert r.json()["identity"]["account_username"] == new_name
            # logout clears session and gives a fresh guest username
            r = client.post("/api/account/logout", json={})
            assert r.status_code == 200 and r.json()["identity"]["logged_in"] is False
            fresh_guest = r.json()["identity"]["username"]
            assert fresh_guest != new_name
            # login to the renamed account works from the GUI backend
            r = client.post("/api/account/login", json={
                "username": new_name, "password": "gui-pass-123", "network": "wifi"})
            assert r.status_code == 200, r.text
            # log out, then try to start a test using a registered username as guest:
            # panel rejects the duplicate with 409 before any test thread starts.
            client.post("/api/account/logout", json={})
            r = client.post("/api/start", json={
                "server": base, "token": "tok-accounts", "network": "wifi",
                "username": new_name, "goal": "connected", "goal_count": 1,
                "max_total": 5, "limit": 1})
            assert r.status_code == 409, r.text
        # saved settings never store passwords/tokens
        saved = local_gui.load_saved_settings(str(data_dir))
        assert "password" not in saved and "account_token" not in saved
        persisted = accounts.load_identity(str(data_dir))
        assert "account_token" in persisted  # token lives in identity.json, not settings
    finally:
        server.shutdown()
        server.server_close()


def test_local_gui_account_previous_export_and_token_persistence(acct_panel, tmp_path, monkeypatch):
    controller, base, store = acct_panel
    monkeypatch.setattr(local_gui, "_public_proxy_token", lambda server: "tok-accounts")
    data_dir = tmp_path / "gui-login-data"
    data_dir.mkdir()
    ident = accounts.load_identity(str(data_dir))
    server = local_gui.LocalServer(
        ("127.0.0.1", 0), local_gui.LocalHandler,
        default_server=base, default_client=accounts.active_username(ident),
        runtime_info={"mode": "custom", "mode_label": "تست", "data_dir": str(data_dir),
                      "version": "test"},
        identity=ident)
    port = server.server_address[1]
    thread = __import__("threading").Thread(target=server.serve_forever, daemon=True)
    thread.start()
    gui = "http://127.0.0.1:%d" % port
    try:
        with httpx.Client(base_url=gui) as client:
            uname = ident["guest_username"]
            r = client.post("/api/account/register", json={
                "username": uname, "password": "gui-pass-123",
                "network": "wifi", "server": base})
            assert r.status_code == 200, r.text
            saved_ident = accounts.load_identity(str(data_dir))
            acct_token = saved_ident["account_token"]
            assert acct_token and saved_ident["account_server"] == base
            # store a synced successful config for this registered profile
            with httpx.Client() as panel_client:
                r = panel_client.post(
                    base + "/api/local/results",
                    headers=_probe_headers(user_token=acct_token),
                    json={"client": uname, "network": "wifi", "device_id": "pc-1",
                          "device_name": "Laptop",
                          "results": [{"tag": "sync-ok", "ok": True, "connected": True,
                                       "speed_mbps": 6.5,
                                       "raw": "vless://sync@1.2.3.4:443#sync"}]})
                assert r.status_code == 200, r.text
            # fresh startup (no STATE.creds yet) must forward the identity
            # token to /api/previous and keep it for later exports
            with local_gui.STATE.lock:
                local_gui.STATE.creds = {}
                local_gui.STATE.params = {}
            qs = "server=%s&token=tok-accounts&client=%s&network=wifi" % (base, uname)
            r = client.get("/api/previous?" + qs)
            assert r.status_code == 200, r.text
            assert any(x["tag"] == "sync-ok" for x in r.json()["results"])
            with local_gui.STATE.lock:
                assert local_gui.STATE.creds.get("account_token") == acct_token
            # exports after previous-load must not fall back to the probe
            # token (which is rejected with 401 for registered profiles)
            r = client.get("/api/export?category=success&format=plain")
            assert r.status_code == 200, r.text
            assert "vless://sync@1.2.3.4:443#sync" in r.text
            r = client.get("/api/export-items?category=success")
            assert r.status_code == 200, r.text
            assert any(it["tag"] == "sync-ok" for it in r.json().get("items") or [])
            # if a legacy run wiped account_token from STATE.creds, exports
            # recover it from identity.json
            with local_gui.STATE.lock:
                local_gui.STATE.creds.pop("account_token", None)
            r = client.get("/api/export?category=success&format=plain")
            assert r.status_code == 200, r.text
            assert "vless://sync@1.2.3.4:443#sync" in r.text
    finally:
        with local_gui.STATE.lock:
            local_gui.STATE.creds = {}
            local_gui.STATE.params = {}
        server.shutdown()
        server.server_close()

def test_run_job_passes_account_token_and_device_metadata(monkeypatch):
    from proxgate import local_probe as lp
    lp.STOP_EVENT.clear() if hasattr(lp, "STOP_EVENT") else None
    local_gui.STOP_EVENT.clear()
    seen = []
    posted = {}

    def fake_api(server, path, **kwargs):
        seen.append((path, kwargs))
        if path.startswith("/api/local/candidates"):
            if getattr(fake_api, "n", 0) == 0:
                fake_api.n = 1
                return {"ok": True, "total": 1, "test_url": "https://x/204",
                        "cf_ips": [], "candidates": [
                            {"tag": "c1", "profile": {"outbounds": []}}]}
            return {"ok": True, "total": 1, "test_url": "https://x/204",
                    "cf_ips": [], "candidates": []}
        if path == "/api/local/results":
            posted.update(kwargs.get("body") or {})
            return {"ok": True, "last_run": {"tested": 1, "ok": 1}}
        raise AssertionError(path)

    def fake_probe(candidates, **kwargs):
        res = [{"tag": c["tag"], "ok": True, "connected": True, "fast": False,
                "google_ok": True, "latency_ms": 20.0, "speed_mbps": 2.0}
               for c in candidates]
        cb = kwargs.get("progress_cb")
        if cb:
            for i, item in enumerate(res):
                cb(item, i + 1, len(res))
        return res

    monkeypatch.setattr(lp, "check_local_internet", lambda **kw: {
        "checked": True, "reachable": True, "sufficient": True, "measured": True,
        "latency_ms": 10.0, "bandwidth_mbps": 50.0, "error": "",
        "checked_at": time.time()})
    monkeypatch.setattr(lp, "api_request", fake_api)
    monkeypatch.setattr(lp, "probe_candidates", fake_probe)
    download_kwargs = {}

    def fake_download(*a, **k):
        download_kwargs.update(k)
        return "fake-singbox"

    monkeypatch.setattr(lp, "download_binary", fake_download)
    monkeypatch.setattr(lp, "default_data_dir", lambda: str(__import__("tempfile").mkdtemp()))
    params, creds = local_gui.parse_start_request({
        "server": "https://panel.test/proxgate", "token": "tok", "network": "wifi",
        "username": "User_Pro", "device_id": "pc-dev-9", "device_name": "My Laptop",
        "account_token": "acct-tok-9", "goal": "connected", "goal_count": 1,
        "max_total": 5, "limit": 1})
    try:
        local_gui.run_job(params, creds)
        snap = local_gui.STATE.snapshot()
    finally:
        local_gui.STATE.update(running=False, creds={}, params={}, results=[],
                               summary={}, last_run=None, error="")
    assert snap["phase"] == "done" and snap["goal_reached"] is True
    assert seen, "api should be called"
    assert all(kw.get("user_token") == "acct-tok-9" for _, kw in seen)
    assert any("client=User_Pro" in path and "network=wifi" in path for path, _ in seen)
    assert posted["username"] == "User_Pro" and posted["client"] == "User_Pro"
    assert posted["device_id"] == "pc-dev-9" and posted["device_name"] == "My Laptop"
    assert posted["results"] and posted["results"][0]["tag"] == "c1"
    assert download_kwargs.get("user_token") == "acct-tok-9"


def test_panel_public_account_page_prefix_and_admin_ui(acct_panel):
    controller, base, store = acct_panel
    with httpx.Client() as client:
        page = client.get(base + "/local-client/account/",
                          headers={"X-Forwarded-Prefix": "/proxgate"})
        assert page.status_code == 200
        assert 'const PREFIX = "/proxgate";' in page.text
        assert 'PREFIX + "/local-client/config.json"' in page.text
        assert '__PREFIX__' not in page.text
        admin_page = client.get(base + "/", headers=_admin())
        assert admin_page.status_code == 200
        assert "usersTable" in admin_page.text and "loadUsers" in admin_page.text
        assert "local-client/account/" in admin_page.text
        assert client.get(base + "/api/users").status_code == 401


def test_panel_guest_token_prevents_takeover_and_blocks_client_listing(acct_panel):
    controller, base, store = acct_panel
    with httpx.Client(base_url=base) as client:
        body = {"username": "guest-victim", "device_id": "g-pc",
                "device_name": "Guest PC", "network": "wifi"}
        r = client.post(base + "/api/local/account/guest",
                        headers=_probe_headers(), json=body)
        assert r.status_code == 200 and r.json().get("guest_token")
        guest_token = r.json()["guest_token"]
        post_headers = {**_probe_headers(), "X-Requested-With": "proxgate-panel"}
        r = client.post(base + "/api/local/results", headers=post_headers, json={
            "client": "guest-victim", "network": "wifi",
            "results": [{"tag": "g-ok", "ok": True, "connected": True,
                         "raw": "vless://g@1.1.1.1:443#g"}]})
        assert r.status_code == 200, r.text
        # re-claiming / renaming / registering the existing guest without its
        # ownership token is refused; a wrong token is refused too
        for path, extra in (
            ("/api/local/account/guest", {}),
            ("/api/local/account/guest", {"guest_token": "wrong"}),
            ("/api/local/account/guest/rename",
             {"old_username": "guest-victim", "new_username": "stolen"}),
            ("/api/local/account/guest/rename",
             {"old_username": "guest-victim", "new_username": "stolen",
              "guest_token": "wrong"}),
            ("/api/local/account/register",
             {"username": "guest-victim", "password": "hijack-pass"}),
            ("/api/local/account/register",
             {"username": "guest-victim", "password": "hijack-pass",
              "guest_token": "wrong"}),
        ):
            r = client.post(base + path, headers=_probe_headers(),
                            json={**body, **extra})
            assert r.status_code == 401, (path, extra, r.text)
        # the legitimate owner upgrades using the token from /account/guest
        r = client.post(base + "/api/local/account/register", headers=_probe_headers(),
                        json={"username": "guest-victim", "password": "owner-pass-1",
                              "guest_token": guest_token, "device_id": "g-pc",
                              "device_name": "Guest PC", "network": "wifi"})
        assert r.status_code == 200, r.text
        assert r.json()["registered"] is True
        owner_token = r.json()["token"]
        # registered profile is hidden from public probe callers (no listing,
        # no implicit default-profile leak)
        assert client.get(base + "/api/local/results", headers=_probe_headers()).json()["results"] == []
        assert client.get(base + "/api/local/results?client=guest-victim&network=wifi",
                          headers=_probe_headers()).status_code == 401
        r = client.get(base + "/api/local/results?network=wifi",
                       headers=_probe_headers(user_token=owner_token))
        assert r.status_code == 200 and any(x["tag"] == "g-ok" for x in r.json()["results"])


def test_panel_probe_token_cannot_read_registered_local_profiles(acct_panel):
    controller, base, store = acct_panel
    user = store.register_user("victim-reg", "pass-1234", "pc1", "PC1", "wifi")
    store.record_local_results(
        "victim-reg",
        [{"tag": "secret-tag", "ok": True, "connected": True,
          "raw": "vless://secret@1.2.3.4:443#x"}],
        "wifi", user_id=user["id"], device_id="pc1", device_name="PC1",
        username="victim-reg")
    with httpx.Client(base_url=base) as client:
        h = _probe_headers()
        assert client.get(base + "/api/local/results?client=victim-reg&network=wifi",
                          headers=h).status_code == 401
        assert client.get(base + "/api/local/results?profile=victim-reg::wifi",
                          headers=h).status_code == 401
        assert client.get(base + "/api/local/results?client=victim-reg::wifi",
                          headers=h).status_code == 401
        assert client.get(base + "/api/local/results?client=victim-reg::wifi&network=wifi",
                          headers=h).status_code == 401
        data = client.get(base + "/api/local/results", headers=h).json()
        assert data["results"] == [] and data["clients"] == []
        exp = client.get(base + "/api/local/export?format=plain&category=connected",
                         headers=h).json()
        assert exp["count"] == 0 and "vless://secret@" not in exp["content"]
        assert client.get(base + "/api/local/export?format=plain&category=connected"
                          "&profile=victim-reg::wifi", headers=h).status_code == 401
        assert client.get(base + "/api/local/export-items?category=connected"
                          "&profile=victim-reg::wifi", headers=h).status_code == 401
        assert client.get(base + "/api/local/retest_candidates"
                          "?profile=victim-reg::wifi", headers=h).status_code == 401
        assert client.get(base + "/api/local/link?tag=secret-tag",
                          headers=h).status_code == 404
        # admin keeps full access
        admin_link = client.get(base + "/api/local/link?tag=secret-tag", headers=_admin())
        assert admin_link.status_code == 200 and admin_link.json()["raw"].startswith("vless://secret@")
        admin_exp = client.get(base + "/api/local/export?format=plain&category=connected"
                               "&client=victim-reg&network=wifi", headers=_admin()).json()
        assert admin_exp["count"] == 1 and "vless://secret@" in admin_exp["content"]


def test_panel_account_login_has_rate_limit(acct_panel):
    controller, base, store = acct_panel
    store.register_user("lock-user", "correct-pass", "pc", "PC", "wifi")
    with httpx.Client(base_url=base) as client:
        for _ in range(panel._ACCOUNT_FAIL_LIMIT):
            r = client.post(base + "/api/local/account/login", headers=_probe_headers(),
                            json={"username": "lock-user", "password": "wrong-pass"})
            assert r.status_code == 401, r.text
        blocked = client.post(base + "/api/local/account/login", headers=_probe_headers(),
                              json={"username": "lock-user", "password": "correct-pass"})
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers


def test_store_upgrade_backfills_devices_and_rename_migrates_proxy_profiles(tmp_path):
    path = str(tmp_path / "status.json")
    store = Store(path)
    guest = store.ensure_guest("user-mig", "pc", "PC", "wifi", issue_token=True)
    store.record_local_results(
        "user-mig", [{"tag": "t1", "ok": True, "connected": True, "speed_mbps": 3.0}],
        "wifi", device_id="pc", device_name="PC", username="user-mig")
    store.record_proxy_local_results(
        "user-mig", [{"id": "p1", "ok": True, "telegram_ok": True, "latency_ms": 20.0}],
        "wifi")
    reg = store.register_user("user-mig", "pass-1234", "pc", "PC", "wifi",
                              guest_token=guest["guest_token"])
    devices = {d["device_id"]: d for d in store.list_devices(reg["id"])}
    assert devices["pc"]["networks"] == ["wifi"]
    assert devices["pc"]["counts"]["connected"] == 1
    store.rename_user(reg["id"], "user-mig2")
    assert "p1" in store.proxy_local_results("user-mig2", "wifi", strict=True)
    assert store.proxy_local_results("user-mig", "wifi", strict=True) == {}
    reloaded = Store(path)
    assert "p1" in reloaded.proxy_local_results("user-mig2", "wifi", strict=True)
    assert "t1" in reloaded.local_results("user-mig2", "wifi")
