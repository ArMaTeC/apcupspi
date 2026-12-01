"""Thin unit layer for apc-nmc-web pure functions and the updater's
version comparison — no NUT/UPS hardware needed."""
import configparser
import hashlib
import importlib.util
import io
import json
import os
import socket
import struct
import subprocess
import tarfile
import threading
import time
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "usr/local/bin/apc-nmc-web.py")
MOD = os.path.join(ROOT, "usr/local/bin/apc-nmc-modbus.py")
UPD = os.path.join(ROOT, "usr/local/sbin/apc-nmc-update.sh")


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# Loaded dynamically and monkey-patched by tests — Any silences
# "attribute unknown" diagnostics on ModuleType assignments.
web: Any = _load(WEB, "nmcweb")
mod: Any = _load(MOD, "nmcmodbus")


def _ver_newer(installed, latest):
    """Run the real bash function extracted from the updater."""
    fn = subprocess.run(
        ["sed", "-n", "/^ver_newer/,/^}/p", UPD],
        capture_output=True, text=True, check=True).stdout
    r = subprocess.run(
        ["bash", "-c", fn + f'\nver_newer "{installed}" "{latest}"'],
        check=False, capture_output=True)
    return r.returncode == 0


def test_esc():
    assert web.esc('<a href="x">&') == '&lt;a href=&quot;x&quot;&gt;&amp;'


def test_msgbox_escapes_why():
    """The ?why= query param is user-controlled and must not reach HTML raw."""
    out = web.msgbox(("msg-err", '<script>alert(1)</script>'))
    assert "<script>" not in out
    assert "&lt;script&gt;" in out
    assert out.startswith('<div class="msg-err">')
    assert web.msgbox("") == ""


def test_num():
    assert web.num({"a": "1.5"}, "a") == 1.5
    assert web.num({"a": "x"}, "a", 9) == 9
    assert web.num({}, "a") is None


def test_humanize():
    assert web.humanize("AcceptableInput") == "Acceptable Input"
    assert web.humanize("load_too_low") == "Load too low"
    assert web.humanize("") == ""


def test_ver_newer():
    assert _ver_newer("1.0.3", "1.0.4")
    assert _ver_newer("1.0.3", "1.1.0")
    assert not _ver_newer("1.0.4", "1.0.4")
    assert not _ver_newer("1.0.5", "1.0.4")
    assert not _ver_newer("1.0.4", "")
    assert _ver_newer("unknown", "1.0.4")


def test_update_backups(tmp_path):
    b = tmp_path / "update-backup-20260101-000000"
    b.mkdir()
    (b / "meta").write_text("1.0.2\n1.0.3\n1700000000\n")
    (tmp_path / "update-backup-empty").mkdir()
    baks = web.update_backups(str(tmp_path))
    assert baks[0][1] == "1.0.2"          # version the backup restores
    assert baks[0][2] == 1700000000
    assert len(baks) == 2


def test_config_new_keys(tmp_path):
    new = tmp_path / "nmc.conf.default"
    live = tmp_path / "nmc.conf"
    new.write_text("[web]\napi_token =\nuser = apc\n"
                   "[update]\nverify = checksum\n")
    live.write_text("[web]\nuser = apc\n#api_token = x\n")
    assert web.config_new_keys(str(new), str(live)) == [
        "web.api_token", "update.verify"]


def test_conf_set(tmp_path):
    conf = tmp_path / "nmc.conf"
    conf.write_text("[update]\nrepo = a/b\n#verify = off\n\n[web]\nuser = apc\n")
    web.CONF = str(conf)
    web.conf_set("update", "verify", "strict")     # replaces commented key
    web.conf_set("update", "channel", "branch")    # appends into section
    web.conf_set("web", "api_token", "tok123")     # appends into section
    web.conf_set("newsec", "k", "v")               # creates new section
    t = conf.read_text()
    assert "verify = strict" in t and "#verify" not in t
    assert "channel = branch" in t
    assert "[web]\nuser = apc\napi_token = tok123" in t
    assert "[newsec]\nk = v" in t
    assert "repo = a/b" in t          # untouched


def test_jstr_roundtrip(tmp_path):
    """The bash jstr() must produce valid JSON string content."""
    fn = subprocess.run(
        ["sed", "-n", "/^jstr/,/^}/p", UPD],
        capture_output=True, text=True, check=True).stdout
    raw = 'line one\nline "two"\ttab\\back'
    r = subprocess.run(
        ["bash", "-c", fn + '\njstr "$0"', raw],
        capture_output=True, text=True, check=True)
    assert json.loads('"' + r.stdout + '"') == raw


# ------------------------------------------------------------- roles
def test_parse_user_cred():
    assert web._parse_user_cred("readonly:salt$hash") == \
        ("readonly", "salt$hash")
    assert web._parse_user_cred("device:plainpw") == ("device", "plainpw")
    assert web._parse_user_cred("plainpw") == ("admin", "plainpw")
    # a colon value that doesn't start with a known role stays whole
    assert web._parse_user_cred("we:ird:pw") == ("admin", "we:ird:pw")


def test_cred_ok_hashed_and_plain():
    salt = "00" * 16
    digest = hashlib.pbkdf2_hmac("sha256", b"secret",
                                 bytes.fromhex(salt), 200_000).hex()
    assert web._cred_ok(salt + "$" + digest, "secret")
    assert not web._cred_ok(salt + "$" + digest, "wrong")
    assert web._cred_ok("plaintext", "plaintext")
    assert not web._cred_ok("plaintext", "other")


def test_role_gates():
    assert web.role_post_ok("admin", "/config/users")
    assert not web.role_post_ok("readonly", "/control/ups")
    assert web.role_post_ok("device", "/control/ups/exec")
    assert not web.role_post_ok("device", "/config/notify")
    assert web.role_post_ok("network", "/config/firewall")
    assert not web.role_post_ok("network", "/config/users")
    assert not web.role_post_ok("network", "/config/radius")
    # every logged-in role may view every page; caps gate the actions
    for r in ("device", "network", "readonly"):
        assert web.role_get_ok(r, "/config/system"), r
        assert web.role_get_ok(r, "/control/ups"), r
    # self-service password change is open to every authenticated role
    for r in ("device", "network", "readonly"):
        assert web.role_post_ok(r, "/config/security"), r
    assert not web.role_post_ok("readonly", "/config/users")


def test_role_caps(monkeypatch):
    cp = configparser.RawConfigParser()
    monkeypatch.setattr(web, "_cp", cp)
    # defaults apply while [roles] is unset — matches the shipped model
    assert web.role_caps("device") == {"ups", "control"}
    assert web.role_caps("network") == {"notify", "network"}
    assert web.role_caps("readonly") == set()
    # a configured list overrides the defaults
    cp.add_section("roles")
    cp.set("roles", "device", "ups accounts")
    assert web.role_caps("device") == {"ups", "accounts"}
    # unknown names are dropped
    cp.set("roles", "device", "ups bogus")
    assert web.role_caps("device") == {"ups"}
    # an explicitly empty value is honoured (view-only role)
    cp.set("roles", "device", "")
    assert web.role_caps("device") == set()
    # admin is always full and ignores the section
    cp.set("roles", "admin", "")
    assert web.role_caps("admin") == set(web.ROLE_CAPS)
    # posts follow the capability list
    cp.set("roles", "network", "accounts")
    assert web.role_post_ok("network", "/config/users")
    assert not web.role_post_ok("network", "/config/firewall")


def test_do_roles(tmp_path, monkeypatch):
    conf = tmp_path / "nmc.conf"
    conf.write_text("[web]\nuser = apc\n")
    monkeypatch.setattr(web, "CONF", str(conf))
    form = {"cap_device_ups": ["1"], "cap_device_accounts": ["1"],
            "cap_readonly_notify": ["1"]}
    res = web.do_roles(form)
    assert res[0] == "msg-ok"
    assert web.cfg("roles", "device") == "accounts ups"
    assert web.cfg("roles", "network") == ""       # cleared, not default
    assert web.cfg("roles", "readonly") == "notify"
    assert "admin" not in web.cfg("roles", "admin")  # admin untouched


def test_pg_users_page():
    h = web.pg_users({"__role": "admin", "__csrf": "x"}, "", "tok")
    assert "User Accounts" in h and "Access Permissions" in h
    assert "RADIUS" in h and "Change Password" in h
    # admin sees an editable matrix (device has ups+control checked)
    assert 'name="cap_device_ups" checked>' in h
    assert 'name="cap_device_notify">' in h
    # admin row is all-checked but disabled (not editable)
    assert "Administrator always has full access" in h
    # readonly: matrix renders with every checkbox disabled, no add form
    ro = web.pg_users({"__role": "readonly", "__csrf": "x"}, "", "tok")
    assert "Access Permissions" in ro
    assert 'name="cap_device_ups" disabled>' in ro or \
        'name="cap_device_ups" checked disabled' in ro
    assert "Add User" not in ro
    # but the self-service password form still renders for readonly
    assert 'action="/config/security"' in ro


def test_syslog_target():
    assert web._syslog_target("local") == ("udp", "local", 514)
    assert web._syslog_target("logs.local") == ("udp", "logs.local", 514)
    assert web._syslog_target("10.0.0.2:1514") == ("udp", "10.0.0.2", 1514)
    assert web._syslog_target("tcp://10.0.0.2") == ("tcp", "10.0.0.2", 601)
    assert web._syslog_target("tls://siem.corp") == ("tls", "siem.corp", 6514)
    assert web._syslog_target("tls://siem.corp:6515") == \
        ("tls", "siem.corp", 6515)


def test_radius_hide_pass_roundtrip():
    """Encrypt then decrypt with the RFC 2865 scheme -> original back."""
    secret, auth, pw = b"s3cret", bytes(range(16)), "hunter2"
    enc = web._radius_hide_pass(pw, secret, auth)
    b = hashlib.md5(secret + auth).digest()
    dec = bytes(x ^ y for x, y in zip(enc[:16], b)).rstrip(b"\x00")
    assert dec.decode() == pw


def test_conf_del(tmp_path):
    conf = tmp_path / "nmc.conf"
    conf.write_text("[users]\nbob = x\nalice = y\n\n[web]\nuser = apc\n")
    web.CONF = str(conf)
    web.conf_del("users", "bob")
    t = conf.read_text()
    assert "bob" not in t and "alice" in t and "[web]" in t


# ------------------------------------------------------------- modbus
def _mod_with(d):
    mod.ups_vars = lambda: d
    return mod


def _mbap(tid, uid, pdu):
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, uid) + pdu


VARS = {"ups.status": "OL CHRG", "battery.charge": "97",
        "battery.runtime": "1800", "input.voltage": "231.4",
        "ups.load": "42", "ups.model": "Smart-UPS 750"}


def test_modbus_read_regs():
    m = _mod_with(VARS)
    pdu = struct.pack("!BHH", 0x04, 0, 5)          # FC4, addr 0, 5 regs
    r = m.handle_mbap(_mbap(7, 1, pdu))
    assert r[7] == 0x04 and r[8] == 10             # 5 regs x 2 bytes
    vals = struct.unpack("!5H", r[9:19])
    assert vals[0] == 0b0000000000100001           # OL|CHRG bitmap
    assert vals[1] == 97 and vals[2] == 1800
    assert vals[4] == 2314                          # 231.4 x10


def test_modbus_discretes_and_strings():
    m = _mod_with(VARS)
    r = m.handle_mbap(_mbap(1, 1, struct.pack("!BHH", 0x02, 0, 16)))
    assert r[7] == 0x02 and r[8] == 2               # 2 bytes of bits
    assert r[9] == 0b00100001                       # OL(0) + CHRG(5)
    r = m.handle_mbap(_mbap(1, 1, struct.pack("!BHH", 0x04, 20, 5)))
    assert b"Smart-UPS " in r


def test_modbus_errors_and_write_gate():
    m = _mod_with(VARS)
    r = m.handle_mbap(_mbap(1, 1, struct.pack("!B", 0x63)))
    assert r[7] == (0x63 | 0x80) and r[8] == 1      # illegal function
    r = m.handle_mbap(_mbap(1, 1, struct.pack("!BHH", 0x04, 90, 3)))
    assert r[7] == 0x84 and r[8] == 2               # illegal address
    r = m.handle_mbap(_mbap(1, 1, struct.pack("!BHH", 0x06, 100, 1)))
    assert r[7] == 0x86 and r[8] == 1               # writes gated off
    assert m.handle_mbap(_mbap(1, 9, struct.pack("!B", 0x04))) is None  # unit


def test_modbus_write_path():
    m = _mod_with(VARS)
    m.ALLOW_WRITE = True
    got = []
    m.ups_cmd = lambda c: got.append(c) or "OK"
    r = m.handle_mbap(_mbap(1, 1, struct.pack("!BHH", 0x06, 100, 1)))
    assert r[7] == 0x06 and got == ["test.battery.start"]


def test_beeper_control_actions():
    got = []
    web.ups_cmd = lambda c: got.append(c) or "OK"
    web.log_event = lambda *a, **k: None   # keep tests off the real
    web.save_state = lambda *a, **k: None  # event log + notify channels
    assert web.do_control("beep_on", "", "").startswith("OK")
    assert web.do_control("beep_off", "", "").startswith("OK")
    assert web.do_control("mute", "", "").startswith("OK")
    assert got == ["beeper.enable", "beeper.disable", "beeper.mute"]
    assert web.do_control("nonsense", "", "") == "ERR INVALID"


def test_beeper_radio_options():
    html = web.pg_control({"__csrf": "x"}, cmds=["beeper.enable",
                                               "beeper.disable",
                                               "beeper.mute"])
    for act in ("beep_on", "beep_off", "mute"):
        assert f'value="{act}"' in html
    html = web.pg_control({"__csrf": "x"}, cmds=["load.on"])
    assert "beep_on" not in html and "beep_off" not in html


def test_config_merge_defaults(tmp_path):
    dflt = tmp_path / "nmc.conf.default"
    dflt.write_text("[modbus]\n# daemon bind\nbind = 0.0.0.0\n"
                    "port = 502\n\n[web]\nuser = apc\n")
    conf = tmp_path / "nmc.conf"
    conf.write_text("[web]\nuser = admin\n")
    web.CONF = str(conf)
    merged = web.config_merge_defaults(str(dflt))
    t = conf.read_text()
    assert merged == ["modbus.bind", "modbus.port"]
    assert "[modbus]" in t and "bind = 0.0.0.0" in t
    assert "# daemon bind" in t                # doc comment copied
    assert "user = admin" in t                 # existing value untouched
    assert web.config_merge_defaults(str(dflt)) == []   # idempotent


def test_do_wifi_validation():
    web.wifi_status = lambda: ("enabled", "", True)
    web.net_ifaces = lambda p: ["wlan0"]
    calls = []
    web._nmcli = lambda *a, timeout=15: calls.append(a) or (0, "ok")
    web._run = lambda c, t=20: (0, "")
    web.log_event = lambda *a, **k: None
    assert web.do_wifi({"act": ["on"]})[0] == "msg-ok"
    assert web.do_wifi({"act": ["connect"], "w_ssid": ["Net"],
                        "w_if": ["wlan0"], "w_psk": ["12345678"]})[0] \
        == "msg-ok"
    assert web.do_wifi({"act": ["connect"], "w_ssid": ["Net"],
                        "w_if": ["wlan0"], "w_psk": ["x"]})[0] \
        == "msg-err"                          # too-short passphrase
    assert web.do_wifi({"act": ["connect"], "w_ssid": ["Net"],
                        "w_if": ["eth0"], "w_psk": [""]})[0] \
        == "msg-err"                          # non-wireless ifname
    assert calls[-1] == ("dev", "wifi", "connect", "Net",
                         "ifname", "wlan0", "password", "12345678")


def test_wifi_hw_status(tmp_path):
    cfg = tmp_path / "config.txt"
    cfg.write_text("[all]\ndtoverlay=disable-wifi\ndtparam=watchdog=on\n")
    web.BOOTCFGS = (str(cfg),)
    st = web.wifi_hw_status()
    assert st["wifi"] is True and st["bt"] is False and st["cfg"]
    cfg.write_text("[all]\ndtparam=watchdog=on\n")
    assert web.wifi_hw_status()["wifi"] is False
    web.BOOTCFGS = (str(tmp_path / "missing"),)
    assert web.wifi_hw_status()["cfg"] is False


def test_boot_cfg_pending(tmp_path):
    cfg = tmp_path / "config.txt"
    cfg.write_text("x\n")
    st = tmp_path / "stat"
    web.BOOTCFGS = (str(cfg),)
    web.PROC_STAT = str(st)
    # boot an hour ago, config touched now -> pending
    st.write_text(f"btime {int(time.time()) - 3600}\n")
    assert web.boot_cfg_pending() is True
    # boot in the future (config older than boot) -> not pending
    st.write_text(f"btime {int(time.time()) + 3600}\n")
    assert web.boot_cfg_pending() is False
    st.write_text("garbage\n")
    assert web.boot_cfg_pending() is False
    web.PROC_STAT = str(tmp_path / "gone")
    assert web.boot_cfg_pending() is False


def test_pg_system_wifi_hw_section(tmp_path):
    cfg = tmp_path / "config.txt"
    cfg.write_text("# >>> apc-nmc\n[all]\ndtoverlay=disable-wifi\n"
                   "dtoverlay=disable-bt\n# <<< apc-nmc\n")
    web.BOOTCFGS = (str(cfg),)
    web.wifi_status = lambda: ("enabled", "", False)   # no NM
    web.net_ifaces = lambda p: []
    web.boot_cfg_pending = lambda: True
    a = web.pg_system({"__role": "admin", "__csrf": "X", "__uinfo": ""})
    assert 'value="hw_enable"' in a and 'value="reboot"' in a
    assert "Reboot pending" in a
    assert "disabled at boot" in a
    r = web.pg_system({"__role": "readonly", "__csrf": "X",
                       "__uinfo": ""})
    assert "disabled at boot" in r                    # status visible
    assert 'value="hw_enable"' not in r
    assert 'value="reboot"' not in r                  # but no buttons
    # enabled-in-config but no live radio + pending -> pending label
    cfg.write_text("[all]\n")
    a = web.pg_system({"__role": "admin", "__csrf": "X", "__uinfo": ""})
    assert "pending reboot" in a


def test_do_wifi_hw_actions(tmp_path, monkeypatch):
    req = tmp_path / "wifi-hw.request"
    web.WIFI_HW_REQ = str(req)
    starts = []
    web._sysctl = lambda *a: starts.append(a) or (0, "")
    web.log_event = lambda *a, **k: None
    web.wifi_status = lambda: ("enabled", "", False)  # no NM — must not
    # block boot-config actions
    assert web.do_wifi({"act": ["hw_enable"], "hw": ["wifi"]})[0] \
        == "msg-ok"
    assert req.read_text() == "wifi=enable\n"
    assert starts == [("start", "--no-block", "apc-nmc-wifi-hw.service")]
    assert web.do_wifi({"act": ["hw_disable"], "hw": ["bt"]})[0] \
        == "msg-ok"
    assert req.read_text().endswith("bt=disable\n")
    assert web.do_wifi({"act": ["hw_enable"], "hw": ["gpu"]})[0] \
        == "msg-err"                          # unknown radio
    web._sysctl = lambda *a: (1, "denied")
    req.unlink()
    assert web.do_wifi({"act": ["hw_disable"], "hw": ["wifi"]})[0] \
        == "msg-err"                          # service start failed
    timers = []

    class _T:
        def __init__(self, d, fn):
            timers.append(fn)

        def start(self):
            pass

    monkeypatch.setattr(web.threading, "Timer", _T)
    assert web.do_wifi({"act": ["reboot"]})[0] == "msg-ok"
    assert len(timers) == 1                   # deferred reboot scheduled


def test_wifi_hw_script(tmp_path):
    """Run the real helper against temp config.txt fixtures."""
    script = os.path.join(ROOT, "usr/local/sbin/apc-nmc-wifi-hw.sh")
    cfg = tmp_path / "config.txt"
    req = tmp_path / "wifi-hw.request"

    def run(cfgtxt, reqtxt):
        cfg.write_text(cfgtxt)
        req.write_text(reqtxt)
        subprocess.run(
            ["bash", str(script)], check=True,
            env={**os.environ, "APCNMC_BOOTCFG": str(cfg),
                 "APCNMC_WIFIHW_REQ": str(req)})
        assert not req.exists()              # request consumed
        return cfg.read_text()

    base = ("# >>> apc-nmc\n[all]\nenable_uart=1\n"
            "dtoverlay=disable-wifi\ndtoverlay=disable-bt\n"
            "dtparam=watchdog=on\n[pi5]\ndtoverlay=nospi10\n"
            "# <<< apc-nmc\n")
    # enable wifi: only that overlay goes, everything else preserved
    out = run(base, "wifi=enable\n")
    assert "disable-wifi" not in out
    for keep in ("disable-bt", "enable_uart=1", "watchdog=on",
                 "[pi5]", "nospi10"):
        assert keep in out
    # disable wifi into a block whose [all] exists
    out = run(base, "wifi=disable\n")
    assert "dtoverlay=disable-wifi" in out
    assert out.count("[all]") == 1
    # disable wifi into a block without [all]
    out = run("# >>> apc-nmc\n[pi4]\narm_freq=1750\n# <<< apc-nmc\n",
              "wifi=disable\n")
    assert "[all]\ndtoverlay=disable-wifi\n# <<< apc-nmc" in out
    # no managed block at all -> append a fresh one
    out = run("arm_freq=1500\n", "wifi=disable\n")
    assert out.startswith("arm_freq=1500\n")
    assert "# >>> apc-nmc\n[all]\ndtoverlay=disable-wifi" in out
    # idempotent: second identical request changes nothing
    out2 = run(out, "wifi=disable\n")
    assert out2 == out
    # garbage lines are ignored, file untouched
    out3 = run(out, "gpu=explode\nwifi=maybe\n")
    assert out3 == out


def test_mqtt_wire():
    """The stdlib client speaks enough MQTT for a broker to accept."""
    import socket as _s
    import threading as _t
    srv = _s.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got = []

    def acc():
        c, _ = srv.accept()
        c.settimeout(4)
        got.append(c.recv(4096))                     # CONNECT
        c.sendall(b"\x20\x02\x00\x00")               # CONNACK accept
        got.append(c.recv(4096))                     # PUBLISH
        c.close()

    th = _t.Thread(target=acc, daemon=True)
    th.start()
    port = srv.getsockname()[1]
    ok, err = web.mqtt_publish("127.0.0.1", port, "a/b", '{"x":1}')
    th.join(5)
    srv.close()
    assert ok, err
    assert got[0][0] == 0x10 and b"MQTT" in got[0]   # CONNECT
    assert got[1][0] >> 4 == 3                       # PUBLISH packet
    assert b"a/b" in got[1] and b'{"x":1}' in got[1]


def test_do_services_mqtt(monkeypatch):
    conf = {}
    monkeypatch.setattr(web, "conf_set",
                        lambda s, k, v: conf.__setitem__((s, k), v))
    monkeypatch.setattr(web, "log_event", lambda *a, **k: None)
    sent = []
    monkeypatch.setattr(web, "mqtt_send",
                        lambda p: sent.append(p) or (True, ""))
    f = {"svc": ["mqtt"], "mq_en": ["on"], "mq_host": ["broker.local"],
         "mq_port": ["1883"], "mq_topic": ["apc-nmc/ups"],
         "mq_interval": ["30"], "mq_test": ["1"]}
    assert web.do_services(f)[0] == "msg-ok"
    assert conf[("mqtt", "enabled")] == "1"
    assert conf[("mqtt", "host")] == "broker.local"
    assert conf[("mqtt", "topic")] == "apc-nmc/ups"
    assert sent                                     # test publish ran
    f["mq_host"] = ["bad host!"]
    assert web.do_services(f)[0] == "msg-err"       # host charset
    f["mq_host"] = ["broker.local"]
    f["mq_interval"] = ["5"]
    assert web.do_services(f)[0] == "msg-err"       # interval < 15


def test_do_schedule(monkeypatch):
    conf = {}
    monkeypatch.setattr(web, "conf_set",
                        lambda s, k, v: conf.__setitem__((s, k), v))
    monkeypatch.setattr(web, "log_event", lambda *a, **k: None)
    assert web.do_schedule({"st_wd": ["2"], "st_hr": ["3"],
                            "sd_wd": ["5"], "sd_hr": ["22"],
                            "sd_mode": ["stayoff"]})[0] == "msg-ok"
    assert conf[("schedule", "selftest_weekday")] == "2"
    assert conf[("schedule", "shutdown_weekday")] == "5"
    assert conf[("schedule", "shutdown_mode")] == "stayoff"
    assert web.do_schedule({"st_wd": ["9"]})[0] == "msg-err"
    assert web.do_schedule({"sd_hr": ["25"]})[0] == "msg-err"


def test_maybe_scheduled_shutdown(monkeypatch):
    now = time.localtime()
    conf = {("schedule", "shutdown_weekday"): str(now.tm_wday),
            ("schedule", "shutdown_hour"): str(now.tm_hour),
            ("schedule", "shutdown_mode"): "stayoff"}
    st, calls = {}, []
    monkeypatch.setattr(web, "cfg",
                        lambda s, k, d="": conf.get((s, k), d))
    monkeypatch.setattr(web, "cfg_get", lambda k, d="": st.get(k, d))
    monkeypatch.setattr(web, "cfg_set",
                        lambda k, v: st.__setitem__(k, v))
    monkeypatch.setattr(web, "ups_cmd",
                        lambda c: calls.append(c) or "OK")
    monkeypatch.setattr(web, "log_event", lambda *a, **k: None)
    web._maybe_scheduled_shutdown(True)
    assert calls == ["shutdown.stayoff"]
    web._maybe_scheduled_shutdown(True)             # once per day
    assert calls == ["shutdown.stayoff"]
    web._maybe_scheduled_shutdown(False)            # UPS offline
    assert calls == ["shutdown.stayoff"]


def test_support_bundle(tmp_path, monkeypatch):
    conf = tmp_path / "nmc.conf"
    conf.write_text("[web]\napi_token = secret123\n"
                    "[mqtt]\npassword = hunter2\nhost = m.local\n")
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"cfg": {"pvepower_cfg": {
        "endpoints": [{"token_secret": "pve-secret"}],
        "sources": [{"password": "nut-secret"}]}}}))
    missing = tmp_path / "missing-events.json"
    monkeypatch.setattr(web, "CONF", str(conf))
    monkeypatch.setattr(web, "STATE_FILE", str(state))
    monkeypatch.setattr(web, "EVENTS_FILE", str(missing))
    data = web.support_bundle()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        names = tf.getnames()
        assert "meta.txt" in names and "nmc.conf" in names
        f = tf.extractfile("nmc.conf")
        assert f is not None
        c = f.read().decode()
        f = tf.extractfile("state.json")
        assert f is not None
        sj = f.read().decode()
    assert "secret123" not in c and "hunter2" not in c
    assert "<redacted>" in c and "host = m.local" in c
    assert "pve-secret" not in sj and "nut-secret" not in sj
    assert '"token_secret": "<redacted>"' in sj
    assert '"password": "<redacted>"' in sj


def test_wifi_scan_parse():
    web._nmcli = lambda *a, timeout=15: \
        (0, "CorpNet:80:WPA2\nCorpNet:99:WPA2\nHome:50:\n:10:")
    nets = web.wifi_scan("wlan0")
    assert [n["ssid"] for n in nets] == ["CorpNet", "Home"]
    assert nets[0]["signal"] == 99            # strongest dup wins
    web._nmcli = lambda *a, timeout=15: (1, "err")
    assert web.wifi_scan() == []              # nmcli failure -> []


def test_password_change_per_user(tmp_path):
    conf = tmp_path / "nmc.conf"
    conf.write_text("[web]\nx = 1\n\n[users]\nbob = device:pw12345\n")
    web.CONF = str(conf)
    web._cp.read(str(conf))
    good = {"curp": ["pw12345"], "newp": ["newsecret1"],
            "cfmp": ["newsecret1"]}
    r = web.do_password_change(good, user="bob")
    assert r[0] == "msg-ok", r
    role, cred = web._parse_user_cred(web._cp.get("users", "bob"))
    assert role == "device"                 # role preserved
    assert web._cred_ok(cred, "newsecret1")  # new hash verifies
    # wrong current password -> error, stored hash untouched
    r = web.do_password_change(
        {"curp": ["nope"], "newp": ["x123456"], "cfmp": ["x123456"]},
        user="bob")
    assert r[0] == "msg-err"
    # no local account -> treated as RADIUS-managed, no phantom entry
    r = web.do_password_change(good, user="ghost")
    assert r[0] == "msg-err" and "authentication server" in r[1]
    assert "ghost" not in web._cp.options("users")


def test_datalog_page():
    data = [{"ts": i} for i in range(10)]     # stored oldest -> newest
    p = web.datalog_page(data, 0, 3)
    assert p["total"] == 10
    assert [r["ts"] for r in p["rows"]] == [9, 8, 7]   # newest first
    p = web.datalog_page(data, 8, 3)
    assert [r["ts"] for r in p["rows"]] == [1, 0]      # partial last page
    p = web.datalog_page(data, 20, 3)
    assert p["rows"] == []                     # past end -> empty
    p = web.datalog_page(data, -5, 3)
    assert [r["ts"] for r in p["rows"]] == [9, 8, 7]   # neg off clamps


def test_code_split_parts():
    # every _load_parts file ships and the loaded module exposes all
    # page renderers + POST handlers that used to live in one file
    for name in web._PARTS:
        p = os.path.join(web.ASSET_DIR, name)
        assert os.path.isfile(p), name
        with open(p, encoding="utf-8") as f:
            compile(f.read(), p, "exec")            # syntax check
    for fn in ("pg_home", "pg_status", "pg_control", "pg_outlets",
               "pg_tests", "pg_config", "pg_users", "pg_system",
               "pg_events", "pg_data", "pg_about", "pg_network",
               "pg_nut", "pg_host", "pg_help", "pg_404",
               "do_config", "do_users", "do_roles", "do_notify_config",
               "do_update_apply", "do_wifi", "do_control", "do_test",
               "pg_proxmox", "do_proxmox"):
        assert callable(getattr(web, fn)), fn


def test_do_config_alarm(monkeypatch):
    # beeper instcmd only fires on a real change and only when the UPS
    # supports it — the mute-only driver must not error on plain saves
    fired = []
    st = {"cfg": {}}
    monkeypatch.setattr(web, "load_state", lambda: st)
    monkeypatch.setattr(web, "cfg_set", lambda k, v: st["cfg"].__setitem__(k, v))
    monkeypatch.setattr(web, "log_event", lambda *a, **k: None)
    monkeypatch.setattr(web, "ups_rw", lambda: set())
    monkeypatch.setattr(web, "ups_setvar", lambda v, x: "OK")
    monkeypatch.setattr(web, "ups_cmd", lambda c: fired.append(c) or "OK")

    def run(alarm, status="", cmds=("beeper.mute",)):
        fired.clear()
        monkeypatch.setattr(web, "ups_vars",
                            lambda: ({"ups.beeper.status": status}
                                     if status else {}))
        monkeypatch.setattr(web, "ups_cmds", lambda: list(cmds))
        return web.do_config({"alarm": [alarm]})

    # mute-only UPS, untouched default (1) → no cmd, no error
    assert run("1") == ("msg-ok", "Configuration saved.")
    assert not fired
    # picking "never" on a UPS lacking beeper.disable → clear warning
    cls, txt = run("3")
    assert cls == "msg-err" and "not supported" in txt and not fired
    # supported command fires when the selection changes
    cls, txt = run("3", cmds=["beeper.disable", "beeper.mute"])
    assert cls == "msg-ok" and fired == ["beeper.disable"]
    # same-as-current selection is a no-op even when supported
    assert run("4", status="muted",
               cmds=["beeper.mute"]) == ("msg-ok", "Configuration saved.")
    assert not fired
    # mute works on the mute-only UPS when explicitly picked
    assert run("4") == ("msg-ok", "Configuration saved.")
    assert fired == ["beeper.mute"]


def test_help_pages():
    # every registered topic renders real content and has a TOC entry
    for slug, title, _ in web.HELP_TOPICS:
        h = web.pg_help({}, slug)
        assert 'helptoc' in h and 'class="here"' in h
        assert web.esc(title) in h
        assert 'missing or not yet' not in h, slug
    # unknown slugs fall back to index
    assert 'Getting Around' in web.pg_help({}, 'nope')
    # kv() tooltips appear for known labels only
    assert 'class="tip"' in web.kv('Battery Charge', 'x')
    assert 'class="tip"' not in web.kv('Some Other Label', 'x')


def test_ups_cmd_retry():
    w = _load(WEB, "web2")          # fresh module — no cross-test stubs
    calls = {"instcmd": 0, "set_var": 0}
    class N:
        def instcmd(self, u, c):
            calls["instcmd"] += 1
            return "ERR TRYAGAIN" if calls["instcmd"] == 1 else "OK"
        def set_var(self, u, v, x):
            calls["set_var"] += 1
            return "ERR LOST" if calls["set_var"] == 1 else "OK"
    w.nut = N()
    w.save_state = lambda *a, **k: None
    # transient instcmd/setvar failures get one automatic retry
    assert w.ups_cmd("beeper.mute") == "OK"
    assert calls["instcmd"] == 2
    assert w.ups_setvar("ups.test", "1") == "OK"
    assert calls["set_var"] == 2


def test_do_datalog_energy(monkeypatch):
    # energy rate/currency save through conf_set into [device]
    writes = []
    st = {"cfg": {}}
    monkeypatch.setattr(web, "load_state", lambda: st)
    monkeypatch.setattr(web, "cfg_set", lambda k, v: st["cfg"].__setitem__(k, v))
    monkeypatch.setattr(web, "conf_set",
                        lambda s, k, v: writes.append((s, k, v)))
    monkeypatch.setattr(web, "log_event", lambda *a, **k: None)
    assert web.do_datalog({"dl_rate": ["0.25"], "dl_cur": ["£"],
                           "dl_ret": ["2"], "dl_unit": ["24"]}) == \
        ("msg-ok", "Data-log settings saved.")
    assert ("device", "energy_rate", "0.25") in writes
    assert ("device", "energy_currency", "£") in writes
    assert st["cfg"]["datalog_hours"] == 48
    # bad rate rejected
    cls, _ = web.do_datalog({"dl_rate": ["abc"]})
    assert cls == "msg-err"


def test_trap_channel_config(monkeypatch):
    assert "trap" in web.NOTIFY_CHANNELS
    st = {"cfg": {"notify_trap_dest": "mgr.local",
                  "notify_trap_comm": "secret"}}
    monkeypatch.setattr(web, "load_state", lambda: st)
    n = web.notify_cfg()
    assert n["trap_dest"] == "mgr.local" and n["trap_comm"] == "secret"
    # do_notify_test('trap') fires _send_trap with the configured values
    sent = []
    monkeypatch.setattr(web, "_send_trap",
                        lambda d, c, t, s: sent.append((d, c)))
    monkeypatch.setattr(web, "log_event", lambda *a, **k: None)
    cls, _ = web.do_notify_test("trap")
    assert cls == "msg-ok" and sent == [("mgr.local", "secret")]


def test_runtime_and_outlet_fmt(monkeypatch):
    # runtime shows '2h 15m' style everywhere
    assert "2h 15m" in web.fmt_runtime({"battery.runtime": "8100"})
    monkeypatch.setattr(web, "ups_cmds", dict)
    h = web.pg_outlets({"__role": "admin", "__csrf": "X", "__uinfo": "",
                        "ups.status": "OL",
                        "outlet.group.count": "1",
                        "outlet.group.0.id": "MOG",
                        "outlet.group.0.name": "UPS Outlets",
                        "outlet.group.0.status": "on"})
    assert 'class="gstat">On<' in h


def test_battery_date_format(monkeypatch):
    # ISO battery.date renders MM/DD/YYYY to match the event log
    monkeypatch.setattr(web, "ups_cmds", dict)
    monkeypatch.setattr(web, "ups_vars", lambda: {
        "battery.date": "2026-10-22",
        "battery.date.maintenance": "2031-04-22",
        "ups.status": "OL"})
    frags = web._status_frags({"ups.status": "OL",
                               "battery.date": "2026-10-22",
                               "battery.date.maintenance": "2031-04-22"})
    assert "10/22/2026" in frags["stTop"]
    assert "04/22/2031" in frags["stTop"]


def test_pve_remote_nut_protocol():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def server():
        conn, _ = srv.accept()
        with conn:
            f = conn.makefile("rw", encoding="utf-8", newline="\n")
            while True:
                line = f.readline()
                if not line:
                    break
                line = line.rstrip("\n")
                if line.startswith(("USERNAME ", "PASSWORD ")):
                    f.write("OK\n")
                elif line == "LIST VAR rackups":
                    f.write("BEGIN LIST VAR rackups\n")
                    f.write('VAR rackups ups.status "OL CHRG"\n')
                    f.write('VAR rackups battery.charge "98"\n')
                    f.write("END LIST VAR rackups\n")
                else:
                    f.write("ERR UNKNOWN-COMMAND\n")
                f.flush()
        srv.close()

    t = threading.Thread(target=server, daemon=True)
    t.start()
    vars_ = web._nut_read_vars("127.0.0.1", port, "rackups",
                               "reader", "pw", timeout=3)
    t.join(3)
    assert vars_["ups.status"] == "OL CHRG"
    assert vars_["battery.charge"] == "98"


# ------------------------------------------------------------ Proxmox power
def _pve_test_cfg(**kw):
    c = dict(web.PVEPOWER_DEFAULTS)
    c.update({
        "enabled": True,
        "dry_run": False,
        "on_battery_s": 10,
        "runtime_below_s": None,
        "charge_below_pct": None,
        "low_battery": False,
        "continue_on_comms": True,
        "restore_stable_s": 5,
        "force_stop_after_s": 30,
        "endpoints": [{"id": "pve", "name": "PVE", "api_url": "https://pve:8006",
                       "token_id": "ups@pve!shutdown", "token_secret": "secret"}],
        "sources": [],
        "rules": [],
    })
    c.update(kw)
    return c


def _pve_rule(**kw):
    r = {"id": "r1", "name": "db", "enabled": True, "endpoint": "pve",
         "node": "pve1", "kind": "qemu", "vmid": 100, "feeds": ["local"],
         "logic": "any", "shutdown": True, "startup": True, "delay_s": 2,
         "start_delay_s": 3, "order": 1, "force_stop_after_s": None}
    r.update(kw)
    return r


def _patch_pvepower_state(monkeypatch, cfg=None):
    store = {"cfg": {}, "pvepower": {"feeds": {}, "rules": {}}}
    if cfg is not None:
        store["cfg"]["pvepower_cfg"] = cfg
    monkeypatch.setattr(web, "load_state", lambda: store)
    monkeypatch.setattr(web, "cfg_get",
                        lambda k, d=None: store["cfg"].get(k, d))
    monkeypatch.setattr(web, "cfg_set",
                        lambda k, v: store["cfg"].__setitem__(k, v))
    monkeypatch.setattr(web, "save_state", lambda d: store.update(d))
    monkeypatch.setattr(web, "log_event", lambda *a, **k: None)
    return store


def test_pve_feed_state_fail_safe():
    f = web._pve_update_feed({}, {"ups.status": "OB", "battery.charge": "90"},
                             True, "", "local", 1000)
    assert f["on_battery"] and f["on_since"] == 1000
    # continuous outage keeps the original start time
    f = web._pve_update_feed(f, {"ups.status": "OB"}, True, "", "local", 1005)
    assert f["on_since"] == 1000
    # losing contact does not erase or fabricate an outage
    f = web._pve_update_feed(f, {}, False, "timeout", "local", 1010)
    assert f["on_battery"] and f["on_since"] == 1000
    assert not f["reachable"] and f["error"] == "timeout"
    blind = web._pve_update_feed({}, {}, False, "timeout", "local", 1000)
    assert not blind.get("on_battery") and not blind.get("reachable")
    # mains_since is the start of one continuous stable-on-mains period
    f = web._pve_update_feed(f, {"ups.status": "OL"}, True, "", "local", 1020)
    assert not f["on_battery"] and f["mains_since"] == 1020
    f = web._pve_update_feed(f, {"ups.status": "OL"}, True, "", "local", 1029)
    assert f["mains_since"] == 1020
    # a status without OL/OB is unusable rather than evidence of mains power
    bad = web._pve_update_feed({}, {"ups.status": "CAL"}, True, "", "local", 1)
    assert not bad["reachable"] and "neither OL nor OB" in bad["error"]


def test_pve_trigger_conditions_and_comms_loss():
    cfg = _pve_test_cfg(charge_below_pct=30, runtime_below_s=600,
                        on_battery_s=10, low_battery=True)
    feed = {"reachable": True, "on_battery": True, "on_since": 1000,
            "charge": 80, "runtime": 1200, "low_battery": False}
    assert web.pve_feed_trigger_reason(feed, cfg, 1005) is None
    assert "on battery" in web.pve_feed_trigger_reason(feed, cfg, 1011)
    feed["charge"] = 30
    assert "charge" in web.pve_feed_trigger_reason(feed, cfg, 1005)
    feed.update(charge=80, runtime=600)
    assert "runtime" in web.pve_feed_trigger_reason(feed, cfg, 1005)
    feed.update(runtime=1200, low_battery=True)
    assert "low" in web.pve_feed_trigger_reason(feed, cfg, 1005)
    # charge/runtime/low-battery are battery-only conditions
    feed["on_battery"] = False
    assert web.pve_feed_trigger_reason(feed, cfg, 1005) is None
    # a confirmed outage countdown can continue while communication is lost
    feed = {"reachable": False, "on_battery": True, "on_since": 1000}
    assert "contact lost" in web.pve_feed_trigger_reason(feed, cfg, 1011)
    cfg["continue_on_comms"] = False
    assert web.pve_feed_trigger_reason(feed, cfg, 1011) is None
    # but an already latched trigger remains latched while blind
    feed["latched_reason"] = "UPS reports low/depleted battery"
    assert web.pve_feed_trigger_reason(feed, cfg, 1011) == \
        "UPS reports low/depleted battery"


def test_pve_rule_feed_logic():
    cfg = _pve_test_cfg()
    feeds = {
        "local": {"reachable": True, "on_battery": True, "on_since": 1000,
                  "charge": 100, "runtime": 3600},
        "rack2": {"reachable": True, "on_battery": True, "on_since": 1000,
                  "charge": 100, "runtime": 3600},
    }
    r = _pve_rule(feeds=["local", "rack2"], logic="any")
    trig, reason = web.pve_rule_trigger(r, feeds, cfg, 1011)
    assert trig and "local:" in reason
    r["logic"] = "all"
    assert web.pve_rule_trigger(r, feeds, cfg, 1011)[0]
    feeds["rack2"]["on_battery"] = False
    assert not web.pve_rule_trigger(r, feeds, cfg, 1011)[0]
    r["logic"] = "any"
    assert web.pve_rule_trigger(r, feeds, cfg, 1011)[0]


def test_pve_evaluate_shutdown_then_start(monkeypatch):
    cfg = _pve_test_cfg(rules=[_pve_rule()])
    store = _patch_pvepower_state(monkeypatch, cfg)
    launched = []
    monkeypatch.setattr(web, "_pvepower_launch",
                        lambda c, r, a, reason="": launched.append((r["id"], a)))
    feeds = {"local": {"reachable": True, "on_battery": True, "on_since": 1001,
                       "charge": 100, "runtime": 3600}}
    web._pvepower_evaluate(cfg, feeds, 1002)
    web._pvepower_evaluate(cfg, feeds, 1014)
    assert launched == []                       # trigger arms, rule delay runs
    web._pvepower_evaluate(cfg, feeds, 1016)
    assert launched == [("r1", "shutdown")]
    rs = store["pvepower"]["rules"]["r1"]
    assert rs["shutdown_state"] == "pending" and rs["shutdown_attempts"] == 1

    # Simulate the worker result, then stable mains. The start delay is counted
    # from the first poll where stable mains is confirmed.
    web._pvepower_rule_state("r1", {"shutdown_state": "sent", "stopped_by_us": True})
    feeds = {"local": {"reachable": True, "on_battery": False, "mains_since": 1020,
                       "charge": 100, "runtime": 3600}}
    web._pvepower_evaluate(cfg, feeds, 1026)
    assert launched == [("r1", "shutdown")]
    web._pvepower_evaluate(cfg, feeds, 1029)
    assert launched == [("r1", "shutdown"), ("r1", "start")]
    rs = store["pvepower"]["rules"]["r1"]
    assert rs["start_state"] == "pending" and rs["start_attempts"] == 1


def test_pve_evaluate_dry_run_and_no_blind_start(monkeypatch):
    cfg = _pve_test_cfg(dry_run=True, rules=[_pve_rule(delay_s=0, start_delay_s=0)])
    store = _patch_pvepower_state(monkeypatch, cfg)
    launched = []
    monkeypatch.setattr(web, "_pvepower_launch",
                        lambda c, r, a, reason="": launched.append((r["id"], a)))
    feeds = {"local": {"reachable": True, "on_battery": True, "on_since": 990,
                       "charge": 100, "runtime": 3600}}
    web._pvepower_evaluate(cfg, feeds, 1001)
    rs = store["pvepower"]["rules"]["r1"]
    assert launched == [] and rs.get("would_shutdown")
    # Unreachable/on-battery cannot prove mains is stable; no simulated start.
    feeds["local"].update(reachable=False)
    web._pvepower_evaluate(cfg, feeds, 1010)
    assert not store["pvepower"]["rules"]["r1"].get("would_start")
    # Reachable stable mains completes both halves of the dry-run episode.
    feeds = {"local": {"reachable": True, "on_battery": False, "mains_since": 1000,
                       "charge": 100, "runtime": 3600}}
    web._pvepower_evaluate(cfg, feeds, 1006)
    assert store["pvepower"]["rules"]["r1"].get("would_start")
    assert launched == []


def test_pve_form_validation_and_secret_retention():
    cfg = _pve_test_cfg()
    c, err = web._pve_save_endpoint(cfg, {
        "eid": [""], "ename": ["Cluster"], "eurl": ["https://pve.local:8006"],
        "etokenid": ["ups@pve!newtoken"], "esecret": ["tok-secret"]})
    assert err == ""
    ep = next(e for e in c["endpoints"] if e["token_id"] == "ups@pve!newtoken")
    assert ep["token_secret"] == "tok-secret"
    # editing with a blank secret retains the stored one
    c2, err = web._pve_save_endpoint(c, {
        "eid": [ep["id"]], "ename": ["Cluster"], "eurl": [ep["api_url"]],
        "etokenid": [ep["token_id"]], "esecret": [""]})
    assert err == ""
    ep = next(e for e in c2["endpoints"] if e["id"] == ep["id"])
    assert ep["token_secret"] == "tok-secret"
    c3, err = web._pve_save_rule(c2, {
        "rid": [""], "rname": ["database"], "renabled": ["1"],
        "rendpoint": [ep["id"]], "rnode": ["pve1"], "rkind": ["lxc"],
        "rvmid": ["101"], "feeds": ["local"], "rlogic": ["any"],
        "rshutdown": ["1"], "rstartup": ["1"], "rdelay": ["10"],
        "rstartdelay": ["20"], "rorder": ["5"], "rforce": [""]})
    assert err == "" and c3["rules"][0]["kind"] == "lxc"
    assert c3["rules"][0]["vmid"] == 101 and c3["rules"][0]["feeds"] == ["local"]
    # invalid endpoint/VMID and a rule with no action are rejected
    bad = web._pve_save_rule(c2, {"rendpoint": ["missing"], "rnode": ["pve1"],
                                  "rkind": ["qemu"], "rvmid": ["100"],
                                  "rshutdown": ["1"]})[1]
    assert "endpoint" in bad.lower()
    noact = web._pve_save_rule(c2, {"rendpoint": [ep["id"]], "rnode": ["pve1"],
                                    "rkind": ["qemu"], "rvmid": ["100"]})[1]
    assert "shutdown, start" in noact


def test_proxmox_capability_and_page_render(monkeypatch):
    assert web.role_post_ok("admin", "/config/proxmox")
    assert not web.role_post_ok("device", "/config/proxmox")
    cfg = _pve_test_cfg(rules=[_pve_rule()])
    _patch_pvepower_state(monkeypatch, cfg)
    monkeypatch.setattr(web, "pvepower_cfg", lambda: cfg)
    monkeypatch.setattr(web, "pvepower_state",
                        lambda: {"feeds": {"local": {"reachable": True}},
                                 "rules": {}})
    h = web.pg_proxmox({"__role": "admin", "__csrf": "x"}, "")
    assert "Proxmox Power" in h and "DRY RUN" not in h
    assert "1. Proxmox Clusters" in h
    assert "3. Assign VM/LXC Power Actions" in h
    assert "On UPS Trigger" in h and "On Power Restored" in h and "pve1" in h
    ro = web.pg_proxmox({"__role": "readonly", "__csrf": "x"}, "")
    assert "cannot change Proxmox power automation" in ro


def test_pve_discovered_guest_selection_and_quick_rule(monkeypatch):
    cfg = _pve_test_cfg()
    # A discovered guest selection supplies endpoint/node/type/VMID even when
    # the manual advanced fields are empty.
    c, err = web._pve_save_rule(cfg, {
        "rid": [""], "rname": ["database"], "renabled": ["1"],
        "rguest": ["pve|pve1|lxc|101"], "feeds": ["local"],
        "rlogic": ["any"], "rshutdown": ["1"], "rstartup": ["1"],
        "rdelay": ["0"], "rstartdelay": ["5"], "rorder": ["100"],
        "rforce": [""]})
    assert err == ""
    assert c["rules"][0]["endpoint"] == "pve"
    assert c["rules"][0]["node"] == "pve1"
    assert c["rules"][0]["kind"] == "lxc"
    assert c["rules"][0]["vmid"] == 101

    # Quick assignment creates the default protect rule: shutdown on the UPS
    # trigger and start again after stable mains returns.
    c2, err = web._pve_quick_rule(cfg, {
        "qendpoint": ["pve"], "qnode": ["pve1"], "qkind": ["qemu"],
        "qvmid": ["100"], "qname": ["database"], "qaction": ["protect"],
        "qlogic": ["all"], "qfeeds": ["local"]})
    assert err == ""
    rule = c2["rules"][0]
    assert rule["shutdown"] and rule["startup"]
    assert rule["logic"] == "all" and rule["feeds"] == ["local"]
    # shutdown-only quick assignment disables the restore action.
    c3, err = web._pve_quick_rule(cfg, {
        "qendpoint": ["pve"], "qnode": ["pve1"], "qkind": ["qemu"],
        "qvmid": ["100"], "qname": ["database"], "qaction": ["shutdown"],
        "qlogic": ["any"], "qfeeds": ["local"]})
    assert err == "" and not c3["rules"][0]["startup"]
    # the same target cannot be configured twice.
    dupe = web._pve_quick_rule(c2, {
        "qendpoint": ["pve"], "qnode": ["pve1"], "qkind": ["qemu"],
        "qvmid": ["100"], "qaction": ["protect"]})[1]
    assert "already exists" in dupe


def test_pve_quick_assignment_render(monkeypatch):
    cfg = _pve_test_cfg()
    store = _patch_pvepower_state(monkeypatch, cfg)
    store[web.PVEPOWER_GUESTS_KEY] = {"pve": {"ts": 1000, "guests": [
        {"vmid": 100, "node": "pve1", "kind": "qemu", "name": "database",
         "status": "running", "template": False}]}}
    monkeypatch.setattr(web, "pvepower_cfg", lambda: cfg)
    monkeypatch.setattr(web, "pvepower_state",
                        lambda: {"feeds": {}, "rules": {}})
    h = web.pg_proxmox({"__role": "admin", "__csrf": "x"}, "")
    assert "database" in h and 'name="qaction"' in h
    assert "Shutdown on UPS trigger" in h and "start on restore" in h
    assert 'value="pve|pve1|qemu|100"' in h


def test_pve_stale_pending_retries_and_dry_run_rearms(monkeypatch):
    # A pending action stranded by a service restart becomes retryable after
    # the bounded pending timeout rather than wedging the rule forever.
    rs = {"shutdown_state": "pending", "shutdown_attempts": 1,
          "shutdown_pending_ts": 1000}
    assert not web._pvepower_retry_ok(rs, "shutdown", 1120)
    assert web._pvepower_retry_ok(rs, "shutdown", 1121)
    rs["shutdown_attempts"] = 3
    assert not web._pvepower_retry_ok(rs, "shutdown", 2000)

    cfg = _pve_test_cfg(dry_run=True, rules=[_pve_rule(delay_s=0, start_delay_s=0)])
    store = _patch_pvepower_state(monkeypatch, cfg)
    monkeypatch.setattr(web, "_pvepower_launch", lambda *a, **k: None)
    ob = {"local": {"reachable": True, "on_battery": True, "on_since": 990,
                    "charge": 100, "runtime": 3600}}
    ol = {"local": {"reachable": True, "on_battery": False, "mains_since": 1000,
                    "charge": 100, "runtime": 3600}}
    web._pvepower_evaluate(cfg, ob, 1001)
    web._pvepower_evaluate(cfg, ol, 1006)
    first = dict(store["pvepower"]["rules"]["r1"])
    assert first.get("would_shutdown") and first.get("would_start")
    # A fresh outage clears the completed simulation and logs/marks it again.
    ob["local"]["on_since"] = 2000
    web._pvepower_evaluate(cfg, ob, 2011)
    second = store["pvepower"]["rules"]["r1"]
    assert second.get("would_shutdown") == 2011
    assert not second.get("would_start")


def test_pve_live_monitor_exposes_countdown(monkeypatch):
    cfg = _pve_test_cfg(rules=[_pve_rule()])
    state = {"feeds": {"local": {
        "reachable": True, "on_battery": True, "on_since": 1000,
        "charge": 90, "runtime": 1800, "ts": 1006}}, "rules": {}}
    monkeypatch.setattr(web, "pvepower_cfg", lambda: cfg)
    monkeypatch.setattr(web, "pvepower_state", lambda: state)
    monkeypatch.setattr(web.time, "time", lambda: 1007)

    view = web.pvepower_live_view()
    assert view["feeds"]["local"]["state"] == "on battery"
    assert "on battery 7s" in view["feeds"]["local"]["detail"]
    assert "polled 1s ago" in view["feeds"]["local"]["detail"]
    assert "waiting for trigger" in view["rules"]["r1"]["state"]
    assert "7s/10s" in view["rules"]["r1"]["state"]

    rule = cfg["rules"][0]
    armed = web._pve_rule_live_text(rule, {"trigger_since": 1005},
                                    state["feeds"], cfg, 1006)
    assert "triggered" in armed and "shutdown in 1s" in armed

    h = web.pg_proxmox({"__role": "admin", "__csrf": "x"}, "")
    assert "/config/proxmox/live.json" in h
    assert "pvefeed-state-local" in h and "pverule-state-r1" in h
    assert "waiting for trigger" in h


def test_pve_pause_and_none_rule_forms():
    cfg = _pve_test_cfg()
    ep = cfg["endpoints"][0]["id"]
    base = {"rendpoint": [ep], "rnode": ["pve1"], "rkind": ["qemu"],
            "rvmid": ["100"], "feeds": ["local"], "rlogic": ["any"],
            "rdelay": ["0"], "rstartdelay": ["0"], "rorder": ["100"],
            "rforce": [""]}

    c, err = web._pve_save_rule(cfg, dict(base, raction=["suspend"], rrestore=["auto"]))
    assert err == ""
    rule = c["rules"][0]
    assert rule["trigger_action"] == "suspend"
    assert rule["restore_action"] == "resume"
    assert web._pve_trigger_word(rule) == "pause"
    assert web._pve_restore_word(rule) == "resume"

    c, err = web._pve_save_rule(cfg, dict(base, raction=["none"], rrestore=["none"]))
    assert err == ""
    assert c["rules"][0]["trigger_action"] == "none"
    assert c["rules"][0]["restore_action"] == "none"
    assert not c["rules"][0]["shutdown"] and not c["rules"][0]["startup"]

    bad = web._pve_save_rule(cfg, dict(base, raction=["none"], rrestore=["auto"]))[1]
    assert "requires" in bad


def test_pve_pause_quick_actions_and_monitor_render():
    cfg = _pve_test_cfg()
    c, err = web._pve_quick_rule(cfg, {
        "qendpoint": ["pve"], "qnode": ["pve1"], "qkind": ["qemu"],
        "qvmid": ["100"], "qname": ["database"], "qaction": ["pause_resume"],
        "qlogic": ["any"], "qfeeds": ["local"]})
    assert err == ""
    assert c["rules"][0]["trigger_action"] == "suspend"
    assert c["rules"][0]["restore_action"] == "resume"

    c, err = web._pve_quick_rule(cfg, {
        "qendpoint": ["pve"], "qnode": ["pve1"], "qkind": ["qemu"],
        "qvmid": ["100"], "qname": ["database"], "qaction": ["pause"],
        "qlogic": ["any"], "qfeeds": ["local"]})
    assert err == ""
    assert c["rules"][0]["trigger_action"] == "suspend"
    assert c["rules"][0]["restore_action"] == "none"

    c, err = web._pve_quick_rule(cfg, {
        "qendpoint": ["pve"], "qnode": ["pve1"], "qkind": ["qemu"],
        "qvmid": ["100"], "qname": ["database"], "qaction": ["none"],
        "qlogic": ["any"], "qfeeds": ["local"]})
    assert err == ""
    assert c["rules"][0]["trigger_action"] == "none"
    assert c["rules"][0]["restore_action"] == "none"


def test_pve_pause_worker_uses_suspend_and_resume(monkeypatch):
    cfg = _pve_test_cfg(rules=[_pve_rule(
        trigger_action="suspend", restore_action="resume")])
    rule = cfg["rules"][0]
    _patch_pvepower_state(monkeypatch, cfg)
    calls = []

    def fake_info(ep, r):
        qmp = "paused" if calls else "running"
        return {"status": "running", "qmpstatus": qmp}, ""

    def fake_command(ep, r, action, force_after=None):
        calls.append((action, force_after))
        return True, "accepted"

    monkeypatch.setattr(web, "pve_guest_info", fake_info)
    monkeypatch.setattr(web, "pve_guest_command", fake_command)
    monkeypatch.setattr(web, "log_event", lambda *a, **k: None)

    web._pvepower_execute(cfg, rule, "shutdown", "test outage")
    web._pvepower_execute(cfg, rule, "start", "power restored")
    assert calls == [("suspend", None), ("resume", None)]


def test_pve_none_action_evaluates_without_power_command(monkeypatch):
    cfg = _pve_test_cfg(rules=[_pve_rule(
        shutdown=False, startup=False, trigger_action="none",
        restore_action="none", delay_s=0)])
    _patch_pvepower_state(monkeypatch, cfg)
    launched = []
    monkeypatch.setattr(web, "_pvepower_launch",
                        lambda cfg, rule, action, reason="": launched.append(action))
    feeds = {"local": {"reachable": True, "on_battery": True, "on_since": 990,
                       "charge": 100, "runtime": 3600}}
    web._pvepower_evaluate(cfg, feeds, 1001)
    assert launched == []


def test_pve_already_paused_completion_rearms_rule(monkeypatch):
    cfg = _pve_test_cfg(rules=[_pve_rule(
        trigger_action="suspend", restore_action="resume",
        delay_s=0, start_delay_s=0)])
    store = _patch_pvepower_state(monkeypatch, cfg)
    store["pvepower"]["rules"]["r1"] = {"shutdown_state": "sent"}
    monkeypatch.setattr(web, "_pvepower_launch", lambda *a, **k: None)
    mains = {"local": {"reachable": True, "on_battery": False,
                       "mains_since": 990, "charge": 100, "runtime": 3600}}
    web._pvepower_evaluate(cfg, mains, 1001)
    assert "shutdown_state" not in store["pvepower"]["rules"]["r1"]


def test_pve_pause_actions_rendered(monkeypatch):
    cfg = _pve_test_cfg()
    store = _patch_pvepower_state(monkeypatch, cfg)
    store[web.PVEPOWER_GUESTS_KEY] = {"pve": {"ts": 1000, "guests": [
        {"vmid": 100, "node": "pve1", "kind": "qemu", "name": "database",
         "status": "running", "template": False}]}}
    monkeypatch.setattr(web, "pvepower_cfg", lambda: cfg)
    monkeypatch.setattr(web, "pvepower_state",
                        lambda: {"feeds": {}, "rules": {}})
    h = web.pg_proxmox({"__role": "admin", "__csrf": "x"}, "")
    assert "Pause on UPS trigger" in h
    assert "Do nothing (monitor only)" in h
    assert "Pause/suspend this guest" in h
