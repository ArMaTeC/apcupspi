"""Proxmox VM/LXC power automation linked to UPS state.

This part is loaded into apc-nmc-web.py's shared namespace.  It implements a
small, stdlib-only subset of the PVE-UPS appliance model inside the NMC UI:

* one local UPS plus optional remote NUT UPS feeds,
* AND/OR feed logic per guest rule,
* time/runtime/charge/low-battery shutdown triggers,
* dry-run-first safety, persisted episode state and bounded retries,
* orderly qemu/LXC shutdown or pause/suspend, optional force-stop after
  shutdown, and automatic start/resume after mains power has been stable again.

Only Proxmox API tokens are used; no SSH or host agents are involved.
"""
# Part of apc-nmc-web.py — see that file for the noqa rationale.
# ruff: noqa: BLE001, S110, UP031
# pyright: reportUndefinedVariable=false

import concurrent.futures
import copy
import urllib.error
import urllib.request
from urllib.parse import urlencode

PVEPOWER_CFG_KEY = "pvepower_cfg"
PVEPOWER_STATE_KEY = "pvepower"
PVEPOWER_GUESTS_KEY = "pvepower_guests"

PVEPOWER_DEFAULTS = {
    "enabled": False,
    "dry_run": True,
    # One matching condition is enough, and thresholds apply only while the
    # feed is on battery (the same fail-safe rule as PVE-UPS).
    "on_battery_s": 600,
    "runtime_below_s": 600,
    "charge_below_pct": 30,
    "low_battery": True,
    # A confirmed on-battery countdown survives a later communication loss.
    "continue_on_comms": True,
    # Power restored must stay restored before guests are started again.
    "restore_stable_s": 300,
    # Grace period before a still-running guest is force-stopped. Blank/None
    # disables force-stop; the default matches a conservative server estate.
    "force_stop_after_s": 180,
    "endpoints": [],
    "sources": [],
    "rules": [],
}

_PVE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_PVE_NODE_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$")
_PVE_TOKEN_RE = re.compile(r"^[^\s!]+@[^\s!]+![^\s]+$")
_pvepower_lock = threading.RLock()


def _json_copy(obj):
    return json.loads(json.dumps(obj))


def _pve_bool(v):
    return bool(v) and str(v).lower() not in ("0", "false", "off", "")


def _pve_int(v, default=None, minimum=None, maximum=None):
    if v in (None, ""):
        return default
    try:
        n = int(float(v))
    except (TypeError, ValueError):
        return default
    if minimum is not None and n < minimum:
        return default
    if maximum is not None and n > maximum:
        return default
    return n


def pvepower_cfg():
    """Effective Proxmox automation config, copied out of state.cfg."""
    raw = cfg_get(PVEPOWER_CFG_KEY, {})
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            raw = {}
    if not isinstance(raw, dict):
        raw = {}
    c = copy.deepcopy(PVEPOWER_DEFAULTS)
    for k in c:
        if k in raw and k not in ("endpoints", "sources", "rules"):
            c[k] = raw[k]
    for k in ("endpoints", "sources", "rules"):
        val = raw.get(k)
        c[k] = _json_copy(val) if isinstance(val, list) else []
    # Clamp numeric settings; bad persisted values must never stop the web
    # service or turn into an unsafe trigger.
    for k, lo, hi in (("on_battery_s", 1, 86400),
                      ("runtime_below_s", 1, 86400),
                      ("charge_below_pct", 0, 100),
                      ("restore_stable_s", 0, 86400),
                      ("force_stop_after_s", 5, 3600)):
        if c.get(k) is not None:
            c[k] = _pve_int(c.get(k), PVEPOWER_DEFAULTS.get(k), lo, hi)
    for k in ("enabled", "dry_run", "low_battery", "continue_on_comms"):
        c[k] = _pve_bool(c.get(k))
    return c


def pvepower_save_cfg(c):
    cfg_set(PVEPOWER_CFG_KEY, _json_copy(c))


def pvepower_state():
    st = load_state().get(PVEPOWER_STATE_KEY, {})
    if not isinstance(st, dict):
        st = {}
    st.setdefault("feeds", {})
    st.setdefault("rules", {})
    return _json_copy(st)


def pvepower_save_state(st):
    save_state({PVEPOWER_STATE_KEY: st})


def _pvepower_rule_state(rule_id, updates=None):
    """Read/update one rule's runtime state atomically enough for the web process."""
    with _pvepower_lock:
        st = pvepower_state()
        rs = st["rules"].setdefault(rule_id, {})
        if updates:
            rs.update(updates)
            pvepower_save_state(st)
        return dict(rs)


def _pvepower_clear_rule_states():
    with _pvepower_lock:
        st = pvepower_state()
        st["rules"] = {}
        pvepower_save_state(st)


def _pve_slug(text, fallback="item"):
    s = re.sub(r"[^a-z0-9_-]+", "-", str(text or "").strip().lower())
    s = re.sub(r"-+", "-", s).strip("-_")
    return (s or fallback)[:32]


def _pve_unique_id(base, existing):
    base = _pve_slug(base)
    if not _PVE_ID_RE.match(base):
        base = "x" + base[:31]
    if base not in existing:
        return base
    for _ in range(20):
        cand = (base[:24] + "-" + secrets.token_hex(3))[:32]
        if cand not in existing:
            return cand
    return secrets.token_hex(8)


def _pve_find(items, item_id):
    for item in items:
        if item.get("id") == item_id:
            return item
    return None


def _pve_endpoint(cfg, rule_or_id):
    epid = rule_or_id.get("endpoint") if isinstance(rule_or_id, dict) else rule_or_id
    return _pve_find(cfg.get("endpoints", []), epid)


def _pve_rule_label(rule):
    kind = "CT" if rule.get("kind") == "lxc" else "VM"
    name = rule.get("name") or "%s %s" % (kind, rule.get("vmid", "?"))
    return "%s (%s:%s/%s)" % (name, rule.get("endpoint", "?"),
                              rule.get("node", "?"), rule.get("vmid", "?"))


def _pve_trigger_action(rule):
    """Configured outage action, compatible with pre-action-name rules."""
    act = rule.get("trigger_action")
    if act in ("shutdown", "suspend", "none"):
        return act
    return "shutdown" if rule.get("shutdown") else "none"


def _pve_restore_action(rule):
    """Configured recovery action, derived for pre-action-name rules."""
    act = rule.get("restore_action")
    if act in ("start", "resume", "none"):
        return act
    if not rule.get("startup"):
        return "none"
    return "resume" if _pve_trigger_action(rule) == "suspend" else "start"


def _pve_trigger_word(rule):
    return "pause" if _pve_trigger_action(rule) == "suspend" else "shutdown"


def _pve_restore_word(rule):
    return "resume" if _pve_restore_action(rule) == "resume" else "start"


# ------------------------------------------------------------ read-only NUT feeds

def _nut_split_line(line):
    """Split one upsd LIST VAR line honouring quotes and backslash escapes."""
    tokens, buf = [], []
    quoted = escaped = started = False
    for ch in line:
        if escaped:
            buf.append(ch)
            escaped = False
            started = True
        elif ch == "\\":
            escaped = True
        elif ch == '"':
            quoted = not quoted
            started = True
        elif ch in " \t" and not quoted:
            if started:
                tokens.append("".join(buf))
                buf.clear()
                started = False
        else:
            buf.append(ch)
            started = True
    if started:
        tokens.append("".join(buf))
    return tokens


def _nut_read_vars(host, port, ups_name, username="", password="", timeout=4):
    """Read one UPS from a remote upsd. Raises on any failure."""
    sock = socket.create_connection((host, int(port)), timeout)
    try:
        sock.settimeout(timeout)
        f = sock.makefile("rw", encoding="utf-8", newline="\n")

        def req(line):
            f.write(line + "\n")
            f.flush()
            r = f.readline()
            if r == "":
                raise NutError("upsd closed the connection")
            return r.rstrip("\n")

        if username:
            if not req("USERNAME " + username).startswith("OK"):
                raise NutError("username refused")
            if not req("PASSWORD " + password).startswith("OK"):
                raise NutError("password refused")
        first = req("LIST VAR " + ups_name)
        if first.startswith("ERR"):
            raise NutError(first)
        if not first.startswith("BEGIN LIST VAR"):
            raise NutError("unexpected upsd reply")
        out = {}
        for _ in range(1000):
            line = f.readline().rstrip("\n")
            if line.startswith("END LIST VAR"):
                return out
            if line == "":
                raise NutError("eof mid-response")
            p = _nut_split_line(line)
            if len(p) >= 4 and p[0] == "VAR":
                out[p[2]] = p[3]
        raise NutError("too many variables")
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _pve_feed_defs(cfg):
    """[(id,label,source-or-None)] — local first, then configured remote NUT feeds."""
    out = [("local", cfg_get("ups_name", "This UPS"), None)]
    for src in cfg.get("sources", []):
        if src.get("id") and src.get("host") and src.get("ups"):
            out.append((src["id"], src.get("name") or src["id"], src))
    return out


def _pve_poll_source(src):
    try:
        if not (src.get("host") and src.get("ups")):
            return {}, False, "incomplete NUT source"
        vars_ = _nut_read_vars(src.get("host"), src.get("port", 3493),
                               src.get("ups"), src.get("user", ""),
                               src.get("password", ""), timeout=4)
        return vars_, bool(vars_.get("ups.status")), ""
    except Exception as exc:
        return {}, False, str(exc) or type(exc).__name__


def _pve_update_feed(old, vars_, live, err, label, now):
    """Fold one sample into a feed state. Pure apart from the caller's clock."""
    out = dict(old or {})
    out["label"] = label
    out["ts"] = int(now)
    if live:
        status = str(vars_.get("ups.status", ""))
        ts = set(status.split())
        # A status naming neither OL nor OB cannot answer the only question
        # this state machine exists for; treat it as unusable, never as mains.
        usable = bool(ts & {"OL", "OB"})
        out.update({
            "reachable": bool(usable),
            "answered": True,
            "status": status,
            "error": "" if usable else "ups.status names neither OL nor OB",
            "charge": num(vars_, "battery.charge"),
            "runtime": num(vars_, "battery.runtime"),
            "low_battery": bool(ts & {"LB", "FSD"}),
        })
        if not usable:
            return out
        onb = "OB" in ts
        if onb and not out.get("on_battery"):
            out["on_since"] = int(now)
        if onb:
            out.pop("mains_since", None)
        if not onb:
            out.pop("on_since", None)
            # mains_since is the start of one continuous, reachable on-mains
            # period — refreshing it every poll would make the stability timer
            # impossible to reach.
            if not old.get("mains_since") or old.get("on_battery"):
                out["mains_since"] = int(now)
            out.pop("latched_reason", None)
        out["on_battery"] = onb
        return out

    out["answered"] = False
    out["reachable"] = False
    out["error"] = err or "unreachable"
    if not (out.get("on_battery") and out.get("on_since")):
        # No confirmed outage may continue while blind. Fail safe: unreachable
        # is an alarm and never, by itself, a shutdown trigger.
        out["on_battery"] = False
        out.pop("on_since", None)
    out.pop("mains_since", None)
    return out


def pve_feed_trigger_reason(feed, cfg, now=None):
    """Why this feed currently demands shutdown, or None.

    Runtime/charge/low-battery thresholds never fire on mains; while blind only
    a previously confirmed on-battery timer or an already latched trigger can
    continue. This mirrors PVE-UPS's fail-safe doctrine in simplified form.
    """
    now = time.time() if now is None else now
    if not feed.get("on_battery"):
        return None
    if not feed.get("reachable"):
        if feed.get("latched_reason"):
            return feed.get("latched_reason")
        if not cfg.get("continue_on_comms"):
            return None
        since = _pve_int(feed.get("on_since"), None)
        limit = cfg.get("on_battery_s")
        if since and limit and now - since >= limit:
            return ("on battery for %d s ≥ %d s (contact lost; countdown kept running)"
                    % (now - since, limit))
        return None
    if cfg.get("low_battery") and feed.get("low_battery"):
        return "UPS reports low/depleted battery"
    charge = feed.get("charge")
    limit = cfg.get("charge_below_pct")
    if limit is not None and charge is not None and charge <= limit:
        return "charge %.0f%% ≤ %s%%" % (charge, limit)
    runtime = feed.get("runtime")
    limit = cfg.get("runtime_below_s")
    if limit is not None and runtime is not None and runtime <= limit:
        return "runtime remaining %.0f s ≤ %s s" % (runtime, limit)
    since = _pve_int(feed.get("on_since"), None)
    limit = cfg.get("on_battery_s")
    if since and limit is not None and now - since >= limit:
        return "on battery for %d s ≥ %d s" % (now - since, limit)
    return None


def _pve_rule_feed_ids(rule, cfg):
    ids = [x for x in rule.get("feeds", []) if x]
    if ids:
        return ids
    return [fid for fid, _label, _src in _pve_feed_defs(cfg)]


def pve_rule_trigger(rule, feeds, cfg, now=None):
    """(triggered, reason) for one rule under its ANY/ALL feed policy."""
    now = time.time() if now is None else now
    ids = _pve_rule_feed_ids(rule, cfg)
    if not ids:
        return False, ""
    reasons = {}
    for fid in ids:
        feed = feeds.get(fid)
        if not feed:
            reasons[fid] = None
            continue
        reasons[fid] = pve_feed_trigger_reason(feed, cfg, now)
    fired = [(fid, r) for fid, r in reasons.items() if r]
    if rule.get("logic") == "all":
        ready = len(fired) == len(ids)
    else:
        ready = bool(fired)
    if not ready:
        return False, ""
    return True, "; ".join("%s: %s" % (fid, r) for fid, r in fired)


def _pve_feed_mains_ok(feed, stable_s, now):
    if not feed or not feed.get("reachable") or feed.get("on_battery"):
        return False
    since = _pve_int(feed.get("mains_since"), None)
    return since is not None and now - since >= stable_s


# ------------------------------------------------------------ Proxmox API client

def _pve_api(ep, method, path, data=None, timeout=10):
    """One Proxmox API call -> (ok, data-or-error). Never raises."""
    try:
        base = str(ep.get("api_url", "")).rstrip("/")
        if not base:
            return False, "missing API URL"
        url = base + "/api2/json" + path
        headers = {
            "Authorization": "PVEAPIToken=%s=%s" %
            (ep.get("token_id", ""), ep.get("token_secret", "")),
            "User-Agent": "apc-nmc/%s (Proxmox power automation)" % NMC_FW,
        }
        body = None
        if data is not None:
            body = urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=body, headers=headers,
                                     method=method.upper())
        if ep.get("verify_tls"):
            ctx = ssl.create_default_context()
        else:
            # Proxmox defaults to a self-signed node certificate. This is an
            # explicit per-endpoint setting in the UI, not silent global behavior.
            ctx = ssl._create_unverified_context()
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                raw = r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            try:
                detail = exc.read().decode("utf-8", "replace")[:240]
            except Exception:
                detail = ""
            if exc.code in (401, 403):
                return False, "HTTP %s: authentication or privilege failed %s" % (exc.code, detail)
            return False, "HTTP %s: %s" % (exc.code, detail)
        try:
            obj = json.loads(raw) if raw else {}
        except ValueError:
            return False, "invalid JSON response"
        return True, obj.get("data")
    except Exception as exc:
        return False, str(exc) or type(exc).__name__


def pve_test_connection(ep):
    """Validate reachability, token and the VM privileges we need."""
    ok, data = _pve_api(ep, "GET", "/version", timeout=8)
    if not ok:
        return False, "Connection failed: %s" % data
    version = ""
    if isinstance(data, dict):
        version = str(data.get("version") or data.get("release") or "")
    ok, perms = _pve_api(ep, "GET", "/access/permissions", timeout=8)
    if not ok or not isinstance(perms, dict):
        return True, "Connected%s, but permissions could not be read" % (
            " (PVE " + version + ")" if version else "")
    def has(priv):
        for path in ("/", "/vms"):
            ent = perms.get(path)
            if isinstance(ent, dict) and ent.get(priv):
                return True
        return False
    missing = []
    if not has("VM.Audit"):
        missing.append("VM.Audit (list guests)")
    if not has("VM.PowerMgmt"):
        missing.append("VM.PowerMgmt (start/stop guests)")
    msg = "Connected%s." % (" to PVE " + version if version else "")
    if missing:
        msg += " Missing or unconfirmed: " + ", ".join(missing) + "."
    else:
        msg += " VM.Audit and VM.PowerMgmt are available."
    return True, msg


def pve_list_guests(ep):
    ok, data = _pve_api(ep, "GET", "/cluster/resources?type=vm", timeout=10)
    if not ok:
        return False, [], str(data)
    guests = []
    if isinstance(data, list):
        for ent in data:
            if not isinstance(ent, dict):
                continue
            vmid_raw = ent.get("vmid")
            if not isinstance(vmid_raw, (int, str)):
                continue
            kind = str(ent.get("type") or "")
            if kind not in ("qemu", "lxc"):
                continue
            guests.append({
                "vmid": int(vmid_raw),
                "node": str(ent.get("node") or ""),
                "kind": kind,
                "name": str(ent.get("name") or ""),
                "status": str(ent.get("status") or ""),
                "template": bool(ent.get("template")),
            })
    guests.sort(key=lambda g: (g.get("node", ""), g.get("vmid", 0)))
    return True, guests, ""


def _pve_guest_path(rule):
    return "/nodes/%s/%s/%s" % (rule.get("node", ""), rule.get("kind", "qemu"),
                                rule.get("vmid", ""))


def pve_guest_info(ep, rule):
    """Current guest status object -> (dict, error)."""
    ok, data = _pve_api(ep, "GET", _pve_guest_path(rule) + "/status/current", timeout=8)
    if not ok:
        return {}, str(data)
    if isinstance(data, dict):
        return data, ""
    return {}, "unexpected status response"


def pve_guest_status(ep, rule):
    data, err = pve_guest_info(ep, rule)
    if err:
        return "", err
    return str(data.get("status") or ""), ""


def pve_guest_command(ep, rule, action, force_after=None):
    """Issue start/shutdown/stop/suspend/resume for one guest. Returns (ok,message)."""
    path = _pve_guest_path(rule) + "/status/" + action
    data = {}
    if action == "shutdown" and force_after:
        # Proxmox itself enforces the deadline even if this appliance loses
        # connectivity immediately after the request is accepted.
        data = {"timeout": int(force_after), "forceStop": 1}
    ok, data_or_err = _pve_api(ep, "POST", path, data=data, timeout=12)
    if ok:
        return True, "command accepted"
    return False, str(data_or_err)


# ------------------------------------------------------------ automation engine

def _pvepower_update_feeds(cfg, local_vars, local_ok, now):
    # Network reads happen before taking the state lock, so a slow remote upsd
    # cannot block action workers trying to record their result.
    samples = {}
    defs = _pve_feed_defs(cfg)
    remote = [(fid, label, src) for fid, label, src in defs if src]
    if remote:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(remote))) as ex:
            futs = {ex.submit(_pve_poll_source, src): (fid, label)
                    for fid, label, src in remote}
            for fut in concurrent.futures.as_completed(futs):
                fid, label = futs[fut]
                try:
                    vars_, live, err = fut.result()
                except Exception as exc:
                    vars_, live, err = {}, False, str(exc)
                samples[fid] = (vars_, live, err, label)
    with _pvepower_lock:
        st = pvepower_state()
        feeds = st.setdefault("feeds", {})
        for fid, label, src in defs:
            if src is None:
                vars_, live, err = local_vars, local_ok, ""
            else:
                vars_, live, err, _ = samples.get(fid, ({}, False, "not polled", label))
            old = feeds.get(fid, {})
            feeds[fid] = _pve_update_feed(old, vars_, live, err, label, now)
            reason = pve_feed_trigger_reason(feeds[fid], cfg, now)
            if reason:
                feeds[fid]["latched_reason"] = reason
            elif feeds[fid].get("reachable") and not feeds[fid].get("on_battery"):
                feeds[fid].pop("latched_reason", None)
        pvepower_save_state(st)
        return dict(feeds)


def _pvepower_mark_pending_state(rules_state, rule_id, action, now=None):
    """Mark an action pending inside the evaluator's state copy.

    The evaluator saves that copy once before any worker is launched. Keeping
    the write here avoids a fast worker being overwritten by a stale copy of
    the rules state.
    """
    rs = rules_state.setdefault(rule_id, {})
    attempts_key = action + "_attempts"
    rs[action + "_state"] = "pending"
    rs[action + "_pending_ts"] = int(time.time() if now is None else now)
    rs[attempts_key] = int(rs.get(attempts_key) or 0) + 1
    rs["last_error"] = ""


def _pvepower_finish_action(rule_id, action, ok, message, extra=None):
    upd = {
        action + "_state": "sent" if ok else "failed",
        "last_error": "" if ok else message,
        "last_action": action,
        "last_action_ts": int(time.time()),
        "last_action_msg": message,
        action + "_pending_ts": 0,
    }
    if extra:
        upd.update(extra)
    _pvepower_rule_state(rule_id, upd)


def _pvepower_execute(cfg, rule, action, reason=""):
    """Background worker for one guest action. Never raises."""
    label = _pve_rule_label(rule)
    try:
        ep = _pve_endpoint(cfg, rule)
        if not ep:
            _pvepower_finish_action(rule.get("id", ""), action, False,
                                    "Proxmox endpoint no longer exists")
            return
        if action == "shutdown":
            trigger_action = _pve_trigger_action(rule)
            if trigger_action == "none":
                _pvepower_finish_action(rule["id"], action, True,
                                        "no outage action configured")
                return
            word = "pause" if trigger_action == "suspend" else "shutdown"
            force = rule.get("force_stop_after_s")
            if force is None:
                force = cfg.get("force_stop_after_s")
            info, _info_err = pve_guest_info(ep, rule)
            if trigger_action == "suspend" and info.get("qmpstatus") == "paused":
                log_event("Proxmox: %s is already paused; automation will not resume it." % label,
                          "info", kind="other")
                _pvepower_finish_action(rule["id"], action, True, "already paused")
                return
            command = "suspend" if trigger_action == "suspend" else "shutdown"
            ok, msg = pve_guest_command(
                ep, rule, command, force if trigger_action == "shutdown" else None)
            if ok:
                log_event("Proxmox: %s requested for %s (%s)." %
                          (word, label, reason or "UPS trigger"),
                          "warn", kind="shutdown")
                _pvepower_finish_action(rule["id"], action, True, msg,
                                        {"stopped_by_us": True,
                                         "shutdown_at": int(time.time())})
                # Best-effort verification/force-stop. Failure here is logged but
                # does not retract the accepted shutdown command.
                if trigger_action == "shutdown" and force:
                    deadline = time.time() + int(force) + 15
                    time.sleep(min(5, int(force)))
                    status = ""
                    while time.time() < deadline:
                        status, _err = pve_guest_status(ep, rule)
                        if status and status != "running":
                            break
                        time.sleep(5)
                    if status in ("", "running"):
                        # Unknown is treated as still running: the safe failure
                        # is one rejected stop request, not a guest left up.
                        ok2, msg2 = pve_guest_command(ep, rule, "stop")
                        if ok2:
                            log_event("Proxmox: %s did not stop within %ss; force-stop sent." %
                                      (label, force), "crit", kind="shutdown")
                        else:
                            log_event("Proxmox: %s still running and force-stop failed: %s" %
                                      (label, msg2), "crit", kind="shutdown")
            else:
                log_event("Proxmox: %s of %s failed: %s" % (word, label, msg),
                          "crit", kind="shutdown")
                _pvepower_finish_action(rule["id"], action, False, msg)
        elif action == "start":
            restore_action = _pve_restore_action(rule)
            if restore_action == "none":
                _pvepower_finish_action(rule["id"], action, True,
                                        "no recovery action configured")
                return
            word = "resume" if restore_action == "resume" else "start"
            info, info_err = pve_guest_info(ep, rule)
            status = str(info.get("status") or "")
            qmpstatus = str(info.get("qmpstatus") or "")
            if restore_action == "start" and status == "running":
                log_event("Proxmox: %s is already running; start skipped." % label,
                          "info", kind="other")
                _pvepower_finish_action(rule["id"], action, True,
                                        "already running", {"started_at": int(time.time())})
                return
            if restore_action == "resume" and qmpstatus and qmpstatus != "paused":
                log_event("Proxmox: %s is not paused; resume skipped." % label,
                          "info", kind="other")
                _pvepower_finish_action(rule["id"], action, True,
                                        "not paused", {"started_at": int(time.time())})
                return
            if not info and info_err:
                log_event("Proxmox: %s of %s failed: %s" % (word, label, info_err),
                          "crit", kind="other")
                _pvepower_finish_action(rule["id"], action, False, info_err)
                return
            ok, msg = pve_guest_command(ep, rule, restore_action)
            if ok:
                log_event("Proxmox: %s requested for %s (power restored)." % (word, label),
                          "info", kind="other")
                _pvepower_finish_action(rule["id"], action, True, msg,
                                        {"started_at": int(time.time())})
            else:
                log_event("Proxmox: %s of %s failed: %s" % (word, label, msg),
                          "crit", kind="other")
                _pvepower_finish_action(rule["id"], action, False, msg)
    except Exception as exc:
        try:
            log_event("Proxmox: %s %s failed unexpectedly: %s" % (label, action, exc),
                      "crit", kind="other")
            _pvepower_finish_action(rule.get("id", ""), action, False,
                                    str(exc) or type(exc).__name__)
        except Exception:
            pass


def _pvepower_launch(cfg, rule, action, reason=""):
    threading.Thread(target=_pvepower_execute,
                     args=(_json_copy(cfg), dict(rule), action, reason),
                     daemon=True).start()


def _pvepower_retry_ok(rs, action, now=None):
    state = rs.get(action + "_state", "")
    attempts = int(rs.get(action + "_attempts") or 0)
    if attempts >= 3:
        return False
    if state in ("", "failed"):
        return True
    if state != "pending":
        return False
    # A service restart can strand a persisted "pending" action even though
    # its worker thread died with the process. Treat missing/stale pending
    # markers as retryable instead of wedging the rule forever.
    pending_ts = int(rs.get(action + "_pending_ts") or 0)
    if not pending_ts:
        return True
    now = time.time() if now is None else now
    return now - pending_ts > 120


def _pvepower_evaluate(cfg, feeds, now):
    """Evaluate rules and launch due actions. Runs inside the poller.

    State is updated and saved BEFORE workers are launched. A fast worker can
    then write its result without being overwritten by the evaluator's copy.
    """
    actions = []
    with _pvepower_lock:
        st = pvepower_state()
        rules_state = st.setdefault("rules", {})
        stable_s = int(cfg.get("restore_stable_s") or 0)
        changed = False
        for rule in sorted(
                cfg.get("rules", []),
                key=lambda r: (int(r.get("order") or 100), r.get("name") or r.get("id"))):
            if not rule.get("enabled") or not rule.get("id"):
                continue
            rs = rules_state.setdefault(rule["id"], {})
            triggered, reason = pve_rule_trigger(rule, feeds, cfg, now)
            if triggered:
                if not rs.get("trigger_since"):
                    if cfg.get("dry_run") and rs.get("would_start"):
                        # The previous simulated episode completed. Keep its
                        # result visible until the next outage, then re-arm so
                        # every outage exercises both halves of the dry run.
                        for k in ("would_shutdown", "would_start"):
                            rs.pop(k, None)
                    rs["trigger_since"] = int(now)
                    rs["trigger_reason"] = reason
                    changed = True
                elapsed = now - int(rs.get("trigger_since") or now)
                delay = int(rule.get("delay_s") or 0)
                if _pve_trigger_action(rule) != "none" and elapsed >= delay:
                    if cfg.get("dry_run"):
                        if not rs.get("would_shutdown"):
                            rs["would_shutdown"] = int(now)
                            changed = True
                            log_event("Proxmox DRY RUN: would %s %s (%s)." %
                                      (_pve_trigger_word(rule), _pve_rule_label(rule), reason),
                                      "warn", kind="shutdown")
                    elif _pvepower_retry_ok(rs, "shutdown", now):
                        _pvepower_mark_pending_state(rules_state, rule["id"], "shutdown", now)
                        actions.append((rule, "shutdown", reason))
                        changed = True
            else:
                if rs.get("trigger_since"):
                    rs.pop("trigger_since", None)
                    rs.pop("trigger_reason", None)
                    changed = True
                # would_shutdown deliberately survives the end of the outage:
                # in dry-run it is the evidence that allows the recovery half
                # of the simulation to report "would start" as well.

            # Recover only guests this automation actually shut down or paused,
            # and only once every feed selected for the rule has been reachable
            # on mains for the configured stability period. A silent UPS never
            # vouches for mains.
            ids = _pve_rule_feed_ids(rule, cfg)
            mains_ok = bool(ids) and all(
                _pve_feed_mains_ok(feeds.get(fid), stable_s, now) for fid in ids)
            if mains_ok:
                if not rs.get("restore_since"):
                    rs["restore_since"] = int(now)
                    changed = True
                restore_elapsed = now - int(rs.get("restore_since") or now)
                start_delay = int(rule.get("start_delay_s") or 0)
                virtual_stopped = bool(cfg.get("dry_run") and rs.get("would_shutdown"))
                really_stopped = bool(rs.get("stopped_by_us") and
                                      rs.get("shutdown_state") == "sent")
                if really_stopped or virtual_stopped:
                    if _pve_restore_action(rule) != "none" and not triggered and restore_elapsed >= start_delay:
                        if cfg.get("dry_run"):
                            if not rs.get("would_start"):
                                rs["would_start"] = int(now)
                                changed = True
                                log_event("Proxmox DRY RUN: would %s %s (power restored)." %
                                          (_pve_restore_word(rule), _pve_rule_label(rule)),
                                          "info", kind="other")
                        elif _pvepower_retry_ok(rs, "start", now):
                            _pvepower_mark_pending_state(rules_state, rule["id"], "start", now)
                            actions.append((rule, "start", "power restored"))
                            changed = True
                    elif _pve_restore_action(rule) == "none":
                        # No automatic recovery requested: the episode is complete
                        # once mains is stable, so re-arm for the next outage.
                        for k in ("shutdown_state", "shutdown_attempts", "stopped_by_us"):
                            rs.pop(k, None)
                        changed = True
                elif rs.get("shutdown_state") == "sent" and not rs.get("stopped_by_us"):
                    # The guest was already in the requested end state before
                    # automation acted (for example manually paused), so there
                    # is nothing to recover but the rule must still re-arm.
                    for k in ("shutdown_state", "shutdown_attempts", "stopped_by_us"):
                        rs.pop(k, None)
                    changed = True
            else:
                if rs.pop("restore_since", None) is not None:
                    changed = True
                rs.pop("would_start", None)

            # Once a start succeeded, the episode is over and the next outage
            # may use the rule again. A failed start stays visible and can be reset.
            if rs.get("start_state") == "sent":
                for k in ("shutdown_state", "shutdown_attempts", "stopped_by_us",
                          "start_state", "start_attempts", "restore_since",
                          "would_shutdown", "would_start"):
                    rs.pop(k, None)
                changed = True
        if changed or actions:
            pvepower_save_state(st)
    for rule, action, reason in actions:
        _pvepower_launch(cfg, rule, action, reason)


def _pvepower_poll(local_vars, local_ok):
    """Hook called by status_poller after every local UPS poll. Never raises."""
    try:
        cfg = pvepower_cfg()
        now = time.time()
        feeds = _pvepower_update_feeds(cfg, local_vars, local_ok, now)
        if cfg.get("enabled"):
            _pvepower_evaluate(cfg, feeds, now)
    except Exception:
        traceback.print_exc()


# ------------------------------------------------------------ live monitor rendering

def _pve_elapsed(now, since):
    try:
        return max(0, int(now) - int(since))
    except (TypeError, ValueError):
        return 0


def _pve_feed_live(fid, label, feed, cfg, now):
    """JSON-safe live view of one UPS feed."""
    feed = feed or {}
    if feed.get("on_battery"):
        cls, txt = "pill-warn", "on battery"
    elif feed.get("reachable"):
        cls, txt = "pill-ok", "on line"
    else:
        cls, txt = "pill-crit", "unreachable"
    detail = []
    if feed.get("charge") is not None:
        detail.append("%.0f%%" % feed["charge"])
    if feed.get("runtime") is not None:
        detail.append(fmt_runtime({"battery.runtime": str(feed["runtime"])}))
    if feed.get("on_battery") and feed.get("on_since"):
        detail.append("on battery %ds" % _pve_elapsed(now, feed.get("on_since")))
    elif feed.get("reachable") and feed.get("mains_since"):
        detail.append("mains stable %ds" % _pve_elapsed(now, feed.get("mains_since")))
    if feed.get("error"):
        detail.append(str(feed["error"]))
    if feed.get("ts"):
        detail.append("polled %ds ago" % _pve_elapsed(now, feed.get("ts")))
    else:
        detail.append("no poll yet")
    trigger = pve_feed_trigger_reason(feed, cfg, now)
    if trigger:
        detail.append("trigger: " + trigger)
    return {"id": fid, "label": label, "cls": cls, "state": txt,
            "detail": "; ".join(detail)}


def _pve_rule_watch_text(rule, feeds, cfg, now):
    """Explain what the background evaluator is currently waiting on."""
    ids = _pve_rule_feed_ids(rule, cfg)
    if not ids:
        return "no UPS feeds configured"
    bits = []
    any_on_battery = False
    for fid in ids:
        feed = feeds.get(fid)
        if not feed:
            bits.append("%s: no UPS sample yet" % fid)
            continue
        if feed.get("on_battery"):
            any_on_battery = True
            bit = "%s: on battery" % fid
            if feed.get("on_since"):
                elapsed = _pve_elapsed(now, feed.get("on_since"))
                limit = cfg.get("on_battery_s")
                bit += " %ds" % elapsed
                if limit:
                    bit += "/%ds" % int(limit)
            bits.append(bit)
        elif feed.get("reachable"):
            bit = "%s: on line" % fid
            if feed.get("mains_since"):
                bit += " stable %ds" % _pve_elapsed(now, feed.get("mains_since"))
            bits.append(bit)
        else:
            bits.append("%s: unreachable" % fid)
    lead = "waiting for trigger" if any_on_battery else "monitoring"
    return "%s (%s)" % (lead, "; ".join(bits))


def _pve_rule_live_text(rule, rs, feeds, cfg, now):
    """Automation-state cell text shared by HTML and the live JSON endpoint."""
    if not cfg.get("enabled"):
        return "disabled"
    state = []
    if rs.get("trigger_since"):
        state.append("triggered")
        elapsed = _pve_elapsed(now, rs.get("trigger_since"))
        delay = int(rule.get("delay_s") or 0)
        if _pve_trigger_action(rule) != "none" and not rs.get("shutdown_state") \
                and not rs.get("would_shutdown") and elapsed < delay:
            state.append("%s in %ds" % (_pve_trigger_word(rule), delay - elapsed))
    if rs.get("restore_since") and not rs.get("start_state") \
            and not rs.get("would_start"):
        state.append("power stable %ds" % _pve_elapsed(now, rs.get("restore_since")))
    if rs.get("shutdown_state"):
        state.append(_pve_trigger_word(rule) + " " + str(rs.get("shutdown_state")))
    if rs.get("start_state"):
        state.append(_pve_restore_word(rule) + " " + str(rs.get("start_state")))
    if rs.get("would_shutdown"):
        state.append("would %s (dry run)" % _pve_trigger_word(rule))
    if rs.get("would_start"):
        state.append("would %s (dry run)" % _pve_restore_word(rule))
    if rs.get("last_error"):
        state.append("error: " + str(rs.get("last_error")))
    if state:
        return "; ".join(state)
    return _pve_rule_watch_text(rule, feeds, cfg, now)


def pvepower_live_view():
    """Small JSON snapshot polled by the Proxmox configuration page."""
    cfg = pvepower_cfg()
    st = pvepower_state()
    now = time.time()
    feeds = {}
    for fid, label, _src in _pve_feed_defs(cfg):
        feeds[fid] = _pve_feed_live(fid, label, st.get("feeds", {}).get(fid, {}),
                                    cfg, now)
    rules = {}
    for rule in cfg.get("rules", []):
        rid = rule.get("id")
        if not rid:
            continue
        rules[rid] = {
            "state": _pve_rule_live_text(rule, st.get("rules", {}).get(rid, {}),
                                         st.get("feeds", {}), cfg, now),
        }
    if cfg.get("enabled") and not cfg.get("dry_run"):
        mode, mode_cls = "ARMED", "pill-ok"
    elif cfg.get("enabled"):
        mode, mode_cls = "DRY RUN", "pill-crit"
    else:
        mode, mode_cls = "DISABLED", "pill-crit"
    return {"ts": int(now), "mode": mode, "mode_cls": mode_cls,
            "feeds": feeds, "rules": rules}


# ------------------------------------------------------------ guest targeting helpers

def _pve_guest_key(epid, guest):
    return "%s|%s|%s|%s" % (epid, guest.get("node", ""),
                            guest.get("kind", ""), guest.get("vmid", ""))


def _pve_parse_guest_key(value):
    parts = str(value or "").split("|")
    if len(parts) != 4 or not all(parts):
        return None
    epid, node, kind, vmid = parts
    try:
        vmid = int(vmid)
    except ValueError:
        return None
    return epid, node, kind, vmid


def _pve_cached_guest_entries(cfg):
    """[(endpoint, guest, cache-ts)] for all discovered guests."""
    cache = load_state().get(PVEPOWER_GUESTS_KEY, {})
    if not isinstance(cache, dict):
        return []
    out = []
    for ep in cfg.get("endpoints", []):
        ent = cache.get(ep.get("id")) or {}
        for g in ent.get("guests", []) or []:
            out.append((ep, g, int(ent.get("ts") or 0)))
    return out


def _pve_rule_for_guest(cfg, epid, node, kind, vmid, ignore_rid=""):
    for r in cfg.get("rules", []):
        if r.get("id") == ignore_rid:
            continue
        if (r.get("endpoint") == epid and r.get("node") == node and
                r.get("kind") == kind and int(r.get("vmid") or 0) == int(vmid)):
            return r
    return None


# ------------------------------------------------------------ form handling

def _fv(form, key, default=""):
    return form.get(key, [default])[0].strip()


def _pve_save_general(cfg, form):
    c = _json_copy(cfg)
    c["enabled"] = bool(form.get("enabled"))
    c["dry_run"] = bool(form.get("dry_run"))
    vals = {}
    for key, field, lo, hi in (
            ("on_battery_s", "onbat", 1, 86400),
            ("runtime_below_s", "runbelow", 1, 86400),
            ("charge_below_pct", "chgbelow", 0, 100),
            ("restore_stable_s", "restorestable", 0, 86400),
            ("force_stop_after_s", "forceafter", 5, 3600)):
        raw = _fv(form, field)
        vals[key] = _pve_int(raw, None, lo, hi) if raw else None
    if vals["on_battery_s"] is None and vals["runtime_below_s"] is None \
            and vals["charge_below_pct"] is None and not form.get("lowbat"):
        return None, "At least one shutdown trigger condition must be enabled."
    c.update(vals)
    c["low_battery"] = bool(form.get("lowbat"))
    c["continue_on_comms"] = bool(form.get("contcomms"))
    return c, ""


def _pve_save_endpoint(cfg, form):
    c = _json_copy(cfg)
    eid = _fv(form, "eid")
    existing = _pve_find(c["endpoints"], eid) if eid else None
    ids = {e.get("id") for e in c["endpoints"]}
    name = _fv(form, "ename")[:64]
    url = _fv(form, "eurl")[:160].rstrip("/")
    token_id = _fv(form, "etokenid")[:128]
    secret = _fv(form, "esecret")[:256]
    if not eid:
        eid = _pve_unique_id(name or urlparse(url).hostname or "pve", ids)
    if not _PVE_ID_RE.match(eid):
        return None, "Endpoint id may use lowercase letters, digits, '-' and '_' only."
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.path not in ("", "/"):
        return None, "API URL must look like https://pve.example:8006"
    if not _PVE_TOKEN_RE.match(token_id):
        return None, "Token ID must look like user@pve!tokenid"
    if existing and not secret:
        secret = existing.get("token_secret", "")
    if not secret:
        return None, "Token secret is required."
    ep = {
        "id": eid,
        "name": name or eid,
        "api_url": url,
        "token_id": token_id,
        "token_secret": secret,
        "verify_tls": bool(form.get("everify")),
    }
    if existing:
        c["endpoints"] = [ep if e.get("id") == eid else e for e in c["endpoints"]]
    elif eid in ids:
        return None, "An endpoint with that id already exists."
    else:
        c["endpoints"].append(ep)
    return c, ""


def _pve_save_source(cfg, form):
    c = _json_copy(cfg)
    sid = _fv(form, "sid")
    existing = _pve_find(c["sources"], sid) if sid else None
    ids = {s.get("id") for s in c["sources"]}
    if "local" in ids:
        return None, "'local' is reserved for the directly attached UPS."
    name = _fv(form, "sname")[:64]
    host = _fv(form, "shost")[:128]
    ups = _fv(form, "sups")[:64]
    if not sid:
        sid = _pve_unique_id(name or ups or host or "ups", ids | {"local"})
    if not _PVE_ID_RE.match(sid) or sid == "local":
        return None, "UPS feed id may use lowercase letters, digits, '-' and '_' and cannot be 'local'."
    if not host or not re.fullmatch(r"[A-Za-z0-9._:-]+", host):
        return None, "NUT host contains invalid characters."
    if not ups:
        return None, "Remote UPS name is required."
    port = _pve_int(_fv(form, "sport", "3493"), None, 1, 65535)
    if port is None:
        return None, "NUT port must be 1-65535."
    password = _fv(form, "spassword")[:128]
    if existing and not password:
        password = existing.get("password", "")
    src = {"id": sid, "name": name or sid, "host": host, "port": port,
           "ups": ups, "user": _fv(form, "suser")[:64],
           "password": password}
    if existing:
        c["sources"] = [src if s.get("id") == sid else s for s in c["sources"]]
    elif sid in ids:
        return None, "A UPS feed with that id already exists."
    else:
        c["sources"].append(src)
    return c, ""


def _pve_save_rule(cfg, form):
    c = _json_copy(cfg)
    rid = _fv(form, "rid")
    existing = _pve_find(c["rules"], rid) if rid else None
    ids = {r.get("id") for r in c["rules"]}
    name = _fv(form, "rname")[:64]
    if not rid:
        rid = _pve_unique_id(name or ("guest" + _fv(form, "rvmid")), ids)
    if not _PVE_ID_RE.match(rid):
        return None, "Rule id may use lowercase letters, digits, '-' and '_' only."
    picked = _pve_parse_guest_key(_fv(form, "rguest"))
    if picked:
        epid, node, kind, vmid = picked
    else:
        epid = _fv(form, "rendpoint")
        node = _fv(form, "rnode")[:64]
        kind = _fv(form, "rkind")
        vmid = _pve_int(_fv(form, "rvmid"), None, 1, 999999999)
    if not _pve_find(c["endpoints"], epid):
        return None, "Choose a configured Proxmox endpoint."
    if not _PVE_NODE_RE.match(node):
        return None, "Node must be a valid Proxmox node name."
    if kind not in ("qemu", "lxc"):
        return None, "Guest type must be qemu or lxc."
    if vmid is None:
        return None, "VMID must be a number."
    feeds = []
    for fid in form.get("feeds", []):
        if fid == "local" or _pve_find(c["sources"], fid):
            feeds.append(fid)
    logic = _fv(form, "rlogic", "any")
    if logic not in ("any", "all"):
        logic = "any"
    if not feeds:
        feeds = [fid for fid, _l, _s in _pve_feed_defs(c)]
    delay = _pve_int(_fv(form, "rdelay", "0"), None, 0, 86400)
    start_delay = _pve_int(_fv(form, "rstartdelay", "0"), None, 0, 86400)
    order = _pve_int(_fv(form, "rorder", "100"), None, 0, 9999)
    force_raw = _fv(form, "rforce")
    force = _pve_int(force_raw, None, 5, 3600) if force_raw else None
    if delay is None or start_delay is None or order is None:
        return None, "Delay/start delay/order values are invalid."
    if "raction" in form:
        trigger_action = _fv(form, "raction", "shutdown")
    else:
        # Compatibility with the original checkbox form.
        trigger_action = "shutdown" if form.get("rshutdown") else "none"
    if trigger_action not in ("shutdown", "suspend", "none"):
        return None, "Choose a valid outage action."
    if "rrestore" in form:
        restore_mode = _fv(form, "rrestore", "auto")
    else:
        restore_mode = "auto" if form.get("rstartup") else "none"
    if restore_mode not in ("auto", "none"):
        return None, "Choose a valid recovery action."
    if trigger_action == "none" and "raction" not in form and not form.get("rstartup"):
        return None, "A rule must shutdown, start, or both."
    if trigger_action == "none" and restore_mode == "auto":
        return None, "Automatic recovery requires a shutdown or pause outage action."
    shutdown = trigger_action != "none"
    startup = restore_mode == "auto"
    restore_action = "none"
    if startup:
        restore_action = "resume" if trigger_action == "suspend" else "start"
    dupe = _pve_rule_for_guest(c, epid, node, kind, vmid, ignore_rid=rid)
    if dupe:
        return None, ("A rule already exists for that guest: %s." %
                      (dupe.get("name") or dupe.get("id")))
    rule = {"id": rid, "name": name, "enabled": bool(form.get("renabled")),
            "endpoint": epid, "node": node, "kind": kind, "vmid": vmid,
            "feeds": feeds, "logic": logic, "shutdown": shutdown,
            "startup": startup, "trigger_action": trigger_action,
            "restore_action": restore_action,
            "delay_s": delay, "start_delay_s": start_delay,
            "order": order, "force_stop_after_s": force}
    if existing:
        c["rules"] = [rule if r.get("id") == rid else r for r in c["rules"]]
    elif rid in ids:
        return None, "A rule with that id already exists."
    else:
        c["rules"].append(rule)
    return c, ""


def _pve_quick_rule(cfg, form):
    """Create a power-action rule directly from a discovered guest row."""
    c = _json_copy(cfg)
    epid = _fv(form, "qendpoint")
    if not _pve_find(c["endpoints"], epid):
        return None, "Choose a configured Proxmox endpoint."
    node = _fv(form, "qnode")[:64]
    if not _PVE_NODE_RE.match(node):
        return None, "Node must be a valid Proxmox node name."
    kind = _fv(form, "qkind")
    if kind not in ("qemu", "lxc"):
        return None, "Guest type must be qemu or lxc."
    vmid = _pve_int(_fv(form, "qvmid"), None, 1, 999999999)
    if vmid is None:
        return None, "VMID must be a number."
    if _pve_rule_for_guest(c, epid, node, kind, vmid):
        return None, "A rule already exists for that guest."
    action = _fv(form, "qaction", "protect")
    if action not in ("protect", "shutdown", "pause_resume", "pause", "none"):
        return None, "Choose a valid guest action."
    feeds = []
    for fid in form.get("qfeeds", []):
        if fid == "local" or _pve_find(c["sources"], fid):
            feeds.append(fid)
    if not feeds:
        feeds = [fid for fid, _l, _s in _pve_feed_defs(c)]
    logic = _fv(form, "qlogic", "any")
    if logic not in ("any", "all"):
        logic = "any"
    kind_label = "CT" if kind == "lxc" else "VM"
    name = (_fv(form, "qname") or "%s %s" % (kind_label, vmid))[:64]
    rid = _pve_unique_id(name or ("guest" + str(vmid)),
                         {r.get("id") for r in c["rules"]})
    if action in ("pause", "pause_resume"):
        trigger_action = "suspend"
    elif action == "none":
        trigger_action = "none"
    else:
        trigger_action = "shutdown"
    startup = action in ("protect", "pause_resume")
    restore_action = "none"
    if startup:
        restore_action = "resume" if trigger_action == "suspend" else "start"
    rule = {"id": rid, "name": name, "enabled": True,
            "endpoint": epid, "node": node, "kind": kind, "vmid": vmid,
            "feeds": feeds, "logic": logic,
            "shutdown": trigger_action != "none", "startup": startup,
            "trigger_action": trigger_action, "restore_action": restore_action,
            "delay_s": 0, "start_delay_s": 0, "order": 100,
            "force_stop_after_s": None}
    c["rules"].append(rule)
    return c, ""


def _pvepower_test_rule(cfg, rule):
    ep = _pve_endpoint(cfg, rule)
    if not ep:
        return "msg-err", "The rule's Proxmox endpoint no longer exists."
    ok, msg = pve_test_connection(ep)
    if not ok:
        return "msg-err", msg
    status, err = pve_guest_status(ep, rule)
    if err:
        return "msg-err", "Endpoint connects, but the guest could not be read: " + err
    return "msg-ok", "%s Guest %s is currently '%s'." % (
        msg, _pve_rule_label(rule), status or "unknown")


def pvepower_manual_action(cfg, rule, action):
    """Manual one-shot guest power action from the UI (not a dry-run action)."""
    ep = _pve_endpoint(cfg, rule)
    if not ep:
        return "msg-err", "The rule's Proxmox endpoint no longer exists."
    if action not in ("start", "shutdown", "stop", "suspend", "resume"):
        return "msg-err", "Unknown action."
    force = rule.get("force_stop_after_s")
    if force is None:
        force = cfg.get("force_stop_after_s")
    ok, msg = pve_guest_command(ep, rule, action,
                                force if action == "shutdown" else None)
    label = _pve_rule_label(rule)
    shown = "pause" if action == "suspend" else action
    if ok:
        log_event("Proxmox: manual %s requested for %s." % (shown, label),
                  "info" if action in ("start", "resume") else "warn", kind="other")
        return "msg-ok", "%s command accepted for %s." % (shown.capitalize(), label)
    log_event("Proxmox: manual %s failed for %s: %s" % (shown, label, msg),
              "crit", kind="other")
    return "msg-err", "%s failed for %s: %s" % (shown.capitalize(), label, msg)


def do_proxmox(form):
    """POST dispatcher for the Proxmox Power page."""
    cfg = pvepower_cfg()
    act = _fv(form, "act")
    try:
        if act == "save_general":
            new, err = _pve_save_general(cfg, form)
        elif act == "save_endpoint":
            new, err = _pve_save_endpoint(cfg, form)
        elif act == "save_source":
            new, err = _pve_save_source(cfg, form)
        elif act == "save_rule":
            new, err = _pve_save_rule(cfg, form)
        elif act == "quick_rule":
            new, err = _pve_quick_rule(cfg, form)
        else:
            new, err = None, ""
        if new is not None:
            pvepower_save_cfg(new)
            log_event("Proxmox: power automation configuration updated.")
            if act == "quick_rule":
                return "msg-ok", "Guest power assignment saved."
            return "msg-ok", "Configuration saved."
        if err:
            return "msg-err", err

        if act == "del_endpoint":
            eid = _fv(form, "eid")
            if any(r.get("endpoint") == eid for r in cfg.get("rules", [])):
                return "msg-err", "Endpoint is still used by a guest rule."
            cfg["endpoints"] = [e for e in cfg["endpoints"] if e.get("id") != eid]
            pvepower_save_cfg(cfg)
            return "msg-ok", "Endpoint removed."
        if act == "del_source":
            sid = _fv(form, "sid")
            if any(sid in r.get("feeds", []) for r in cfg.get("rules", [])):
                return "msg-err", "UPS feed is still used by a guest rule."
            cfg["sources"] = [s for s in cfg["sources"] if s.get("id") != sid]
            pvepower_save_cfg(cfg)
            return "msg-ok", "UPS feed removed."
        if act == "del_rule":
            rid = _fv(form, "rid")
            cfg["rules"] = [r for r in cfg["rules"] if r.get("id") != rid]
            pvepower_save_cfg(cfg)
            with _pvepower_lock:
                st = pvepower_state()
                st.get("rules", {}).pop(rid, None)
                pvepower_save_state(st)
            return "msg-ok", "Guest rule removed."
        if act == "test_endpoint":
            ep = _pve_endpoint(cfg, _fv(form, "eid"))
            if not ep:
                return "msg-err", "Endpoint not found."
            ok, msg = pve_test_connection(ep)
            log_event("Proxmox: endpoint test for %s: %s" %
                      (ep.get("name") or ep.get("id"), msg),
                      "info" if ok else "warn", kind="other")
            return ("msg-ok" if ok else "msg-err"), msg
        if act == "refresh_guests":
            ep = _pve_endpoint(cfg, _fv(form, "eid"))
            if not ep:
                return "msg-err", "Endpoint not found."
            ok, guests, err = pve_list_guests(ep)
            if not ok:
                return "msg-err", "Guest discovery failed: " + err
            allcache = load_state().get(PVEPOWER_GUESTS_KEY, {})
            if not isinstance(allcache, dict):
                allcache = {}
            allcache[ep["id"]] = {"ts": int(time.time()), "guests": guests}
            save_state({PVEPOWER_GUESTS_KEY: allcache})
            return "msg-ok", "Discovered %d VM/LXC guests on %s." % (
                len(guests), ep.get("name") or ep["id"])
        if act == "test_rule":
            rule = _pve_find(cfg.get("rules", []), _fv(form, "rid"))
            if not rule:
                return "msg-err", "Guest rule not found."
            return _pvepower_test_rule(cfg, rule)
        if act in ("manual_start", "manual_shutdown", "manual_stop",
                   "manual_suspend", "manual_resume"):
            rule = _pve_find(cfg.get("rules", []), _fv(form, "rid"))
            if not rule:
                return "msg-err", "Guest rule not found."
            return pvepower_manual_action(cfg, rule, act.split("_", 1)[1])
        if act == "reset_state":
            _pvepower_clear_rule_states()
            log_event("Proxmox: power automation state reset.", "warn", kind="other")
            return "msg-ok", "Automation state reset."
    except Exception as exc:
        traceback.print_exc()
        return "msg-err", "Proxmox automation error: %s" % exc
    return "msg-err", "Unknown action."


# ------------------------------------------------------------ page rendering

def _pve_check(name, checked):
    return '<input type="checkbox" name="%s"%s>' % (name, " checked" if checked else "")


def _pve_num_input(name, value, minv=0, maxv=86400, width=90, blank=True):
    val = "" if value is None and blank else value
    return ('<input name="%s" type="number" min="%s" max="%s" value="%s" '
            'style="width:%spx">' % (name, minv, maxv, esc(val), width))


def _pve_feed_checkboxes(cfg, selected):
    boxes = []
    for fid, label, _src in _pve_feed_defs(cfg):
        boxes.append('<label style="font-weight:normal;margin-right:12px">'
                     '<input type="checkbox" name="feeds" value="%s"%s> %s</label>'
                     % (esc(fid), " checked" if fid in selected else "", esc(label)))
    return "".join(boxes) or '<span class="mut">No UPS feeds configured</span>'


def _pve_endpoint_options(cfg, cur):
    return "".join('<option value="%s"%s>%s</option>'
                   % (esc(e.get("id", "")), " selected" if e.get("id") == cur else "",
                      esc(e.get("name") or e.get("id")))
                   for e in cfg.get("endpoints", []))


def _pve_discovered_guest_options(cfg, rule=None):
    """Options for choosing a discovered cluster guest in the advanced rule form."""
    rule = rule or {}
    current = (rule.get("endpoint"), rule.get("node"), rule.get("kind"),
               int(rule.get("vmid") or 0)) if rule else None
    opts = ['<option value="">Manual target / not discovered…</option>']
    for ep, g, _ts in _pve_cached_guest_entries(cfg):
        if g.get("template"):
            continue
        key = _pve_guest_key(ep.get("id"), g)
        kind = "CT" if g.get("kind") == "lxc" else "VM"
        label = "%s · %s · %s %s" % (ep.get("name") or ep.get("id"),
                                     g.get("node", "?"), kind, g.get("vmid", "?"))
        if g.get("name"):
            label += " — " + str(g.get("name"))
        if g.get("status"):
            label += " (%s)" % g.get("status")
        selected = (current == (ep.get("id"), g.get("node"), g.get("kind"),
                                int(g.get("vmid") or 0)))
        opts.append('<option value="%s"%s>%s</option>'
                    % (esc(key), " selected" if selected else "", esc(label)))
    return "".join(opts)


def _pve_quick_feed_boxes(cfg):
    boxes = []
    for fid, label, _src in _pve_feed_defs(cfg):
        boxes.append('<label style="font-weight:normal;margin-right:8px;white-space:nowrap">'
                     '<input type="checkbox" name="qfeeds" value="%s" checked> %s</label>'
                     % (esc(fid), esc(label)))
    return "".join(boxes)


def _pve_small_post(d, act, hidden, text, cls="sec", confirm=""):
    inputs = "".join('<input type="hidden" name="%s" value="%s">' % (esc(k), esc(v))
                     for k, v in hidden.items())
    conf = ' onsubmit="return confirm(\'%s\')"' % esc(confirm) if confirm else ""
    return ('<form method="post" action="/config/proxmox" style="display:inline"%s>%s'
            '<input type="hidden" name="act" value="%s">%s'
            '<button class="btn %s" style="padding:2px 8px;font-size:12px">%s</button></form> '
            % (conf, csrf_input(d), esc(act), inputs, cls, esc(text)))


def _pve_endpoint_form(d, cfg, ep=None):
    ep = ep or {}
    eid = ep.get("id", "")
    title = "Edit cluster endpoint" if ep else "Add Proxmox cluster endpoint"
    secret_ph = "leave blank to keep the stored secret" if ep else "token secret (shown once by pveum)"
    return """<details style="margin:8px 0"><summary><b>%s</b></summary>
<form method="post" action="/config/proxmox"><table class="kv">
%s<input type="hidden" name="act" value="save_endpoint"><input type="hidden" name="eid" value="%s">
<tr><td class="lbl">Name</td><td><input name="ename" maxlength="64" value="%s" required></td></tr>
<tr><td class="lbl">API URL%s</td><td><input name="eurl" maxlength="160" value="%s" placeholder="https://pve.example:8006" required></td></tr>
<tr><td class="lbl">Token ID%s</td><td><input name="etokenid" maxlength="128" value="%s" placeholder="ups@pve!shutdown" required></td></tr>
<tr><td class="lbl">Token Secret%s</td><td><input name="esecret" type="password" autocomplete="off" maxlength="256" placeholder="%s"></td></tr>
<tr><td class="lbl">TLS</td><td><label class="f" style="font-weight:normal">%s Verify certificate%s</label></td></tr>
</table><div style="margin-top:10px"><button class="btn">Save Endpoint</button></div></form></details>""" % (
        esc(title), csrf_input(d), esc(eid), esc(ep.get("name", "")),
        tip("One Proxmox VE API URL per server or cluster member, normally port 8006"),
        esc(ep.get("api_url", "")),
        tip("Dedicated API token ID, for example ups@pve!shutdown"), esc(ep.get("token_id", "")),
        tip("Stored in the card state and never displayed again"), esc(secret_ph),
        _pve_check("everify", ep.get("verify_tls")),
        tip("Proxmox uses self-signed certificates by default; enable this after installing a trusted certificate"))


def _pve_source_form(d, cfg, src=None):
    src = src or {}
    sid = src.get("id", "")
    title = "Edit UPS feed" if src else "Add remote NUT UPS feed"
    return """<details style="margin:8px 0"><summary><b>%s</b></summary>
<form method="post" action="/config/proxmox"><table class="kv">
%s<input type="hidden" name="act" value="save_source"><input type="hidden" name="sid" value="%s">
<tr><td class="lbl">Name</td><td><input name="sname" maxlength="64" value="%s" required></td></tr>
<tr><td class="lbl">NUT Host%s</td><td><input name="shost" maxlength="128" value="%s" placeholder="192.168.1.20" required></td></tr>
<tr><td class="lbl">Port</td><td><input name="sport" type="number" min="1" max="65535" value="%s"></td></tr>
<tr><td class="lbl">UPS Name</td><td><input name="sups" maxlength="64" value="%s" placeholder="ups" required></td></tr>
<tr><td class="lbl">Username</td><td><input name="suser" maxlength="64" value="%s" autocomplete="off"></td></tr>
<tr><td class="lbl">Password</td><td><input name="spassword" type="password" maxlength="128" autocomplete="off" placeholder="%s"></td></tr>
</table><div style="margin-top:10px"><button class="btn">Save UPS Feed</button></div></form></details>""" % (
        esc(title), csrf_input(d), esc(sid), esc(src.get("name", "")),
        tip("Any reachable upsd: another NMC Pi, a NAS, or a NUT server"), esc(src.get("host", "")),
        esc(src.get("port", 3493)), esc(src.get("ups", "")), esc(src.get("user", "")),
        "leave blank to keep the stored password" if src else "optional")


def _pve_rule_form(d, cfg, rule=None):
    rule = rule or {}
    rid = rule.get("id", "")
    title = "Edit guest rule" if rule else "Add custom VM/LXC power rule"
    selected = rule.get("feeds") or ["local"]
    force = rule.get("force_stop_after_s")
    endpoints = _pve_endpoint_options(cfg, rule.get("endpoint", ""))
    if not endpoints:
        return '<p class="note">Add a Proxmox cluster before creating guest rules.</p>'
    guest_options = _pve_discovered_guest_options(cfg, rule)
    trigger_action = _pve_trigger_action(rule) if rule else "shutdown"
    restore_mode = "auto" if (not rule or _pve_restore_action(rule) != "none") else "none"

    rows = []
    rows.append('<tr><td class="lbl">Rule Name</td><td>'
                '<input name="rname" maxlength="64" value="%s" placeholder="database VM"></td></tr>'
                % esc(rule.get("name", "")))
    rows.append('<tr><td class="lbl">Enabled</td><td>%s</td></tr>'
                % _pve_check("renabled", rule.get("enabled", True)))
    rows.append('<tr><td class="lbl">Discovered Guest%s</td><td>'
                '<select name="rguest" style="max-width:100%%">%s</select>'
                '<div class="note">Choosing a discovered guest fills cluster, node, type and VMID automatically. '
                'Use the manual target below only when discovery is unavailable.</div></td></tr>'
                % (tip("Pick a VM/LXC discovered from the Proxmox cluster"), guest_options))
    manual = ('<details style="margin-top:4px"><summary>Manual target / advanced</summary><table class="kv">'
              '<tr><td class="lbl">Cluster Endpoint</td><td><select name="rendpoint">%s</select></td></tr>'
              '<tr><td class="lbl">Node</td><td><input name="rnode" maxlength="64" value="%s"></td></tr>'
              '<tr><td class="lbl">Guest</td><td><select name="rkind">'
              '<option value="qemu"%s>VM (qemu)</option><option value="lxc"%s>LXC/CT</option></select> '
              '<input name="rvmid" type="number" min="1" max="999999999" value="%s" style="width:110px"> VMID</td></tr>'
              '</table></details>'
              % (endpoints, esc(rule.get("node", "")),
                 " selected" if rule.get("kind", "qemu") == "qemu" else "",
                 " selected" if rule.get("kind") == "lxc" else "",
                 esc(rule.get("vmid", ""))))
    rows.append('<tr><td class="lbl">Target</td><td>%s</td></tr>' % manual)
    rows.append('<tr><td class="lbl">UPS Feeds%s</td><td>%s</td></tr>'
                % (tip("Choose every UPS feeding this guest. With none selected, all configured feeds are used."),
                   _pve_feed_checkboxes(cfg, selected)))
    rows.append('<tr><td class="lbl">Feed Logic%s</td><td><select name="rlogic">'
                '<option value="any"%s>ANY selected UPS triggers</option>'
                '<option value="all"%s>ALL selected UPS feeds must trigger</option></select></td></tr>'
                % (tip("ANY suits split loads; ALL suits redundant power supplies where every feed must fail"),
                   " selected" if rule.get("logic", "any") == "any" else "",
                   " selected" if rule.get("logic") == "all" else ""))
    rows.append('<tr><td class="lbl">When UPS Trigger Fires%s</td><td><select name="raction">'
                '<option value="shutdown"%s>Shut down this guest</option>'
                '<option value="suspend"%s>Pause/suspend this guest</option>'
                '<option value="none"%s>Do nothing (monitor only)</option></select></td></tr>'
                % (tip("Pause uses Proxmox suspend without writing memory to disk; resume continues the running guest"),
                   " selected" if trigger_action == "shutdown" else "",
                   " selected" if trigger_action == "suspend" else "",
                   " selected" if trigger_action == "none" else ""))
    rows.append('<tr><td class="lbl">When Power Is Restored</td><td><select name="rrestore">'
                '<option value="auto"%s>Start/resume this guest after stable mains</option>'
                '<option value="none"%s>Do nothing</option></select></td></tr>'
                % (" selected" if restore_mode == "auto" else "",
                   " selected" if restore_mode == "none" else ""))
    rows.append('<tr><td class="lbl">Shutdown Delay (s)%s</td><td>'
                '<input name="rdelay" type="number" min="0" max="86400" value="%s"></td></tr>'
                % (tip("Extra delay after the UPS trigger has armed; use ordering/delays for dependency sequencing"),
                   esc(rule.get("delay_s", 0))))
    rows.append('<tr><td class="lbl">Start Delay (s)</td><td>'
                '<input name="rstartdelay" type="number" min="0" max="86400" value="%s"></td></tr>'
                % esc(rule.get("start_delay_s", 0)))
    rows.append('<tr><td class="lbl">Order%s</td><td>'
                '<input name="rorder" type="number" min="0" max="9999" value="%s"></td></tr>'
                % (tip("Lower numbers are evaluated and launched first"), esc(rule.get("order", 100))))
    rows.append('<tr><td class="lbl">Force Stop After (s)%s</td><td>'
                '<input name="rforce" type="number" min="5" max="3600" value="%s" placeholder="global default"></td></tr>'
                % (tip("Blank uses the global force-stop setting"),
                   "" if force is None else esc(force)))

    return """<details style="margin:8px 0"><summary><b>%s</b></summary>
<form method="post" action="/config/proxmox"><table class="kv">
%s<input type="hidden" name="act" value="save_rule"><input type="hidden" name="rid" value="%s">%s
</table><div style="margin-top:10px"><button class="btn">Save Guest Rule</button></div></form></details>""" % (
        esc(title), csrf_input(d), esc(rid), "".join(rows))


def _pve_guest_cache_html(d, cfg, may):
    """Cluster discovery table with one-click guest action assignment."""
    if not cfg.get("endpoints"):
        return '<p class="mut">Add a Proxmox cluster first, then use Discover to load its VM/LXC guests.</p>'
    cache = load_state().get(PVEPOWER_GUESTS_KEY, {})
    if not isinstance(cache, dict):
        cache = {}
    chunks = []
    for ep in cfg.get("endpoints", []):
        epid = ep.get("id")
        ent = cache.get(epid) or {}
        guests = ent.get("guests") or []
        title = ep.get("name") or epid
        if not guests:
            msg = "No guests discovered yet. Use Discover in the cluster table above."
            chunks.append("<h4>%s</h4><p class='mut'>%s</p>" % (esc(title), esc(msg)))
            continue
        rows = []
        for g in guests[:250]:
            kind = "CT" if g.get("kind") == "lxc" else "VM"
            target = "%s %s on %s" % (kind, g.get("vmid", "?"), g.get("node", "?"))
            if g.get("name"):
                target += " — " + str(g.get("name"))
            status = str(g.get("status") or "unknown")
            scls = "pill-ok" if status == "running" else ("pill-crit" if status == "stopped" else "pill-warn")
            existing = _pve_rule_for_guest(cfg, epid, g.get("node", ""),
                                           g.get("kind", ""), int(g.get("vmid") or 0))
            if g.get("template"):
                assignment = '<span class="mut">template — not automated</span>'
            elif existing:
                acts = []
                trigger_action = _pve_trigger_action(existing)
                if trigger_action == "suspend":
                    acts.append("pause after %ss" % int(existing.get("delay_s") or 0))
                elif trigger_action == "shutdown":
                    acts.append("shutdown after %ss" % int(existing.get("delay_s") or 0))
                restore_action = _pve_restore_action(existing)
                if restore_action != "none":
                    acts.append("%s after stable power + %ss" %
                                (_pve_restore_word(existing), int(existing.get("start_delay_s") or 0)))
                assignment = ('<a href="#rule-%s"><span class="pill pill-ok">configured</span></a> %s'
                              % (esc(existing.get("id", "")),
                                 esc("; ".join(acts) or "monitor only")))
            elif may:
                hidden = {
                    "qendpoint": epid, "qnode": g.get("node", ""),
                    "qkind": g.get("kind", ""), "qvmid": g.get("vmid", ""),
                    "qname": g.get("name", ""),
                }
                inputs = "".join('<input type="hidden" name="%s" value="%s">'
                                 % (esc(k), esc(v)) for k, v in hidden.items())
                assignment = (
                    '<form method="post" action="/config/proxmox">%s'
                    '<input type="hidden" name="act" value="quick_rule">%s'
                    '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">'
                    '<select name="qaction">'
                    '<option value="protect">Shutdown on UPS trigger &rarr; start on restore</option>'
                    '<option value="shutdown">Shutdown only</option>'
                    '<option value="pause_resume">Pause on UPS trigger &rarr; resume on restore</option>'
                    '<option value="pause">Pause only</option>'
                    '<option value="none">Do nothing (monitor only)</option></select>'
                    '<select name="qlogic" title="Feed logic">'
                    '<option value="any">ANY selected UPS</option>'
                    '<option value="all">ALL selected UPS feeds</option></select>'
                    '<span>%s</span><button class="btn">Assign</button></div></form>'
                    % (csrf_input(d), inputs, _pve_quick_feed_boxes(cfg)))
            else:
                assignment = '<span class="mut">view only</span>'
            rows.append("<tr><td>%s</td><td><span class='pill %s'>%s</span></td><td>%s</td></tr>"
                        % (esc(target), scls, esc(status), assignment))
        when = time.strftime("%m/%d %H:%M", time.localtime(ent.get("ts", 0)))
        chunks.append("""<h4>%s</h4>
<p class="note">Discovered %s · assign a power action directly, or use the custom rule form below for delays/order/force-stop overrides.</p>
<table class="ev"><tr><th>Guest</th><th>Status</th><th>UPS Power Assignment</th></tr>%s</table>"""
                      % (esc(title), esc(when), "".join(rows)))
    return "".join(chunks)


def pg_proxmox(d, msg: "str | tuple" = ""):
    """Proxmox Power automation page."""
    cfg = pvepower_cfg()
    st = pvepower_state()
    now = time.time()
    m = msgbox(msg)
    role = d.get("__role", "admin")
    may = role_post_ok(role, "/config/proxmox")

    if cfg.get("enabled") and not cfg.get("dry_run"):
        mode, mode_cls = "ARMED", "pill-ok"
    elif cfg.get("enabled"):
        mode, mode_cls = "DRY RUN", "pill-crit"
    else:
        mode, mode_cls = "DISABLED", "pill-crit"
    status_bits = []
    status_bits.append('<span class="pill %s" id="pve-mode-pill">%s</span>' % (
        mode_cls, mode))
    feeds_html = []
    for fid, label, _src in _pve_feed_defs(cfg):
        live = _pve_feed_live(fid, label, st.get("feeds", {}).get(fid, {}), cfg, now)
        feeds_html.append(
            "<tr><td>%s</td><td>%s</td><td><span class='pill %s' id='pvefeed-state-%s'>%s</span></td>"
            "<td id='pvefeed-detail-%s'>%s</td></tr>" % (
                esc(fid), esc(label), live["cls"], esc(fid), live["state"],
                esc(fid), esc(live["detail"])))
    feed_table = ("<table class='ev'><tr><th>ID</th><th>UPS Feed</th><th>State</th><th>Detail</th></tr>%s</table>"
                  % "".join(feeds_html))

    # Endpoint table rows.
    erows = []
    for ep in cfg.get("endpoints", []):
        acts = ""
        if may:
            acts = (_pve_small_post(d, "test_endpoint", {"eid": ep["id"]}, "Test") +
                    _pve_small_post(d, "refresh_guests", {"eid": ep["id"]}, "Discover") +
                    _pve_small_post(d, "del_endpoint", {"eid": ep["id"]}, "Remove", "dan",
                                    "Remove this Proxmox endpoint?"))
        erows.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            esc(ep.get("name") or ep.get("id")), esc(ep.get("api_url", "")),
            esc(ep.get("token_id", "")),
            "yes" if ep.get("verify_tls") else "no", acts))
        if may:
            erows.append("<tr><td colspan='5' style='padding-top:0'>%s</td></tr>" %
                         _pve_endpoint_form(d, cfg, ep))
    endpoints_html = ("<table class='ev'><tr><th>Name</th><th>API URL</th><th>Token</th><th>Verify TLS</th><th>Actions</th></tr>%s</table>"
                      % "".join(erows)) if erows else "<p class='mut'>No Proxmox clusters configured.</p>"
    if may:
        endpoints_html += _pve_endpoint_form(d, cfg)

    # Remote UPS feeds.
    srows = []
    for src in cfg.get("sources", []):
        acts = ""
        if may:
            acts = _pve_small_post(d, "del_source", {"sid": src["id"]}, "Remove", "dan",
                                   "Remove this UPS feed?")
        srows.append("<tr><td>%s</td><td>%s</td><td>%s:%s/%s</td><td>%s</td></tr>" % (
            esc(src.get("id")), esc(src.get("name") or src.get("id")),
            esc(src.get("host", "")), esc(src.get("port", 3493)), esc(src.get("ups", "")), acts))
        if may:
            srows.append("<tr><td colspan='4' style='padding-top:0'>%s</td></tr>" %
                         _pve_source_form(d, cfg, src))
    sources_html = ("<table class='ev'><tr><th>ID</th><th>Name</th><th>NUT UPS</th><th>Actions</th></tr>%s</table>"
                    % "".join(srows)) if srows else "<p class='mut'>Only the local UPS feed is configured.</p>"
    if may:
        sources_html += _pve_source_form(d, cfg)

    # Guest rules.
    rrows = []
    for rule in sorted(cfg.get("rules", []), key=lambda r: (int(r.get("order") or 100), r.get("name") or r.get("id"))):
        rs = st.get("rules", {}).get(rule.get("id"), {})
        state_txt = _pve_rule_live_text(rule, rs, st.get("feeds", {}), cfg, now)
        target = "%s %s on %s" % ("CT" if rule.get("kind") == "lxc" else "VM",
                                  rule.get("vmid"), rule.get("node"))
        acts = ""
        if may:
            acts = (_pve_small_post(d, "test_rule", {"rid": rule["id"]}, "Test") +
                    _pve_small_post(d, "manual_start", {"rid": rule["id"]}, "Start", "sec",
                                    "Start this guest now?") +
                    _pve_small_post(d, "manual_shutdown", {"rid": rule["id"]}, "Shutdown", "dan",
                                    "Shut down this guest now?") +
                    _pve_small_post(d, "manual_suspend", {"rid": rule["id"]}, "Pause", "sec",
                                    "Pause/suspend this guest now?") +
                    _pve_small_post(d, "manual_resume", {"rid": rule["id"]}, "Resume", "sec",
                                    "Resume this guest now?") +
                    _pve_small_post(d, "del_rule", {"rid": rule["id"]}, "Remove", "dan",
                                    "Remove this guest rule?"))
        feeds = ",".join(rule.get("feeds") or ["*"]) + "/" + rule.get("logic", "any")
        trigger_action = _pve_trigger_action(rule)
        if trigger_action == "none":
            trigger_txt = "do nothing"
        else:
            trigger_txt = "%s after %ss" % (
                _pve_trigger_word(rule), int(rule.get("delay_s") or 0))
        restore_action = _pve_restore_action(rule)
        restore_txt = ("%s after stable power + %ss" %
                       (_pve_restore_word(rule), int(rule.get("start_delay_s") or 0))
                       if restore_action != "none" else "—")
        rrows.append("<tr id='rule-%s'><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td><span id='pverule-state-%s'>%s</span></td><td>%s</td></tr>" % (
            esc(rule.get("id", "")), esc(rule.get("name") or rule.get("id")),
            "yes" if rule.get("enabled") else "no",
            esc(target), esc(feeds), esc(trigger_txt), esc(restore_txt),
            esc(rule.get("id", "")), esc(state_txt), acts))
        if may:
            rrows.append("<tr><td colspan='8' style='padding-top:0'>%s</td></tr>" %
                         _pve_rule_form(d, cfg, rule))
    rules_html = ("<table class='ev'><tr><th>Rule</th><th>Enabled</th><th>Guest</th><th>Feeds/Logic</th><th>On UPS Trigger</th><th>On Power Restored</th><th>Automation State</th><th>Actions</th></tr>%s</table>"
                  % "".join(rrows)) if rrows else "<p class='mut'>No guest power rules configured.</p>"
    if may:
        rules_html += _pve_rule_form(d, cfg)

    general = ""
    if may:
        general = """<form method="post" action="/config/proxmox"><table class="kv">
%s<input type="hidden" name="act" value="save_general">
<tr><td class="lbl">Automation</td><td><label class="f" style="font-weight:normal">%s enabled</label>
<label class="f" style="font-weight:normal">%s dry run%s</label></td></tr>
<tr><td class="lbl">On Battery Longer Than (s)%s</td><td>%s</td></tr>
<tr><td class="lbl">Runtime Below (s)%s</td><td>%s</td></tr>
<tr><td class="lbl">Charge Below (%%)%s</td><td>%s</td></tr>
<tr><td class="lbl">UPS Low Battery</td><td><label class="f" style="font-weight:normal">%s trigger when LB/FSD is reported</label></td></tr>
<tr><td class="lbl">Communication Loss</td><td><label class="f" style="font-weight:normal">%s continue a confirmed on-battery countdown</label></td></tr>
<tr><td class="lbl">Mains Stable Before Start (s)%s</td><td>%s</td></tr>
<tr><td class="lbl">Force Stop After (s)%s</td><td>%s</td></tr>
</table><div style="margin-top:12px"><button class="btn">Apply</button></div></form>
<form method="post" action="/config/proxmox" style="margin-top:8px" onsubmit="return confirm('Reset automation episode state? Guests are not powered on or off by this action.')">%s
<input type="hidden" name="act" value="reset_state"><button class="btn sec">Reset automation state</button></form>""" % (
            csrf_input(d), _pve_check("enabled", cfg.get("enabled")),
            _pve_check("dry_run", cfg.get("dry_run")),
            tip("Dry run logs what would happen but sends no Proxmox power commands. Disable it only after tests pass."),
            tip("Empty disables this condition"), _pve_num_input("onbat", cfg.get("on_battery_s")),
            tip("Empty disables this condition"), _pve_num_input("runbelow", cfg.get("runtime_below_s")),
            tip("Empty disables this condition"), _pve_num_input("chgbelow", cfg.get("charge_below_pct"), 0, 100),
            _pve_check("lowbat", cfg.get("low_battery")),
            _pve_check("contcomms", cfg.get("continue_on_comms")),
            tip("Prevents short grid flicker from immediately power-cycling guests"),
            _pve_num_input("restorestable", cfg.get("restore_stable_s")),
            tip("After a graceful shutdown request, force-stop guests still running. Empty disables force-stop."),
            _pve_num_input("forceafter", cfg.get("force_stop_after_s"), 5, 3600),
            csrf_input(d))
    else:
        general = '<p class="note">Your role can view this page but cannot change Proxmox power automation.</p>'

    token_help = """<details style="margin-top:10px"><summary><b>Proxmox API token setup</b></summary>
<p>Create a least-privilege user/token on each Proxmox VE cluster (once per cluster):</p>
<pre style="white-space:pre-wrap;background:var(--surface2);padding:10px;border-radius:6px">pveum user add ups@pve
pveum role add UpsPower -privs "VM.Audit VM.PowerMgmt"
pveum acl modify /vms -user ups@pve -role UpsPower
pveum user token add ups@pve shutdown --privsep 0</pre>
<p class="note">Copy the token secret when Proxmox prints it; it is shown only once.
Use one API URL per node where possible. This feature controls guests directly and does not shut down the Proxmox host itself.</p></details>"""

    assignments_html = _pve_guest_cache_html(d, cfg, may)
    live_js = """<script>
(function () {
    function setText(id, text) {
        var el = document.getElementById(id);
        if (el) el.textContent = text || '';
    }
    function poll() {
        fetch('/config/proxmox/live.json', {credentials: 'same-origin', cache: 'no-store'})
            .then(function (r) {
                if (!r.ok) throw new Error('HTTP ' + r.status);
                return r.json();
            })
            .then(function (d) {
                setText('pve-live-note', 'Live monitor: updated ' +
                    new Date().toLocaleTimeString() + ' — background UPS poll runs every 10 seconds');
                var mode = document.getElementById('pve-mode-pill');
                if (mode && d.mode) {
                    mode.textContent = d.mode;
                    mode.className = 'pill ' + (d.mode_cls || 'pill-crit');
                }
                Object.keys(d.feeds || {}).forEach(function (fid) {
                    var f = d.feeds[fid];
                    var pill = document.getElementById('pvefeed-state-' + fid);
                    if (pill) {
                        pill.textContent = f.state || '';
                        pill.className = 'pill ' + (f.cls || 'pill-crit');
                    }
                    setText('pvefeed-detail-' + fid, f.detail);
                });
                Object.keys(d.rules || {}).forEach(function (rid) {
                    setText('pverule-state-' + rid, (d.rules[rid] || {}).state);
                });
            })
            .catch(function () {
                setText('pve-live-note', 'Live monitor: update failed — retrying');
            });
    }
    poll();
    setInterval(poll, 5000);
})();
</script>"""
    return """<h1 class="page">Proxmox Power</h1>%s
<div class="card"><h3>Automation Status</h3><div class="pad">
<p>%s</p><p class="mut" id="pve-live-note">Live monitor starting…</p>%s
<p class="note">Shutdown triggers are evaluated only while a feed is on battery. Losing contact with a UPS is an alarm, never by itself a shutdown trigger. Automatic starts are limited to guests this automation shut down.</p>
</div></div>
<div class="card"><h3>1. Proxmox Clusters</h3><div class="pad">%s%s</div></div>
<div class="card"><h3>2. UPS Feeds</h3><div class="pad">%s</div></div>
<div class="card"><h3>3. Assign VM/LXC Power Actions</h3><div class="pad"><p class="note">Choose which discovered guests shut down when the UPS trigger conditions in step 4 are met. The protect action also powers the guest back on after mains power has remained stable.</p>%s<h4>Configured Power Rules</h4>%s</div></div>
<div class="card"><h3>4. Trigger &amp; Recovery Settings</h3><div class="pad">%s</div></div>%s""" % (
        m, "".join(status_bits), feed_table, endpoints_html, token_help,
        sources_html, assignments_html, rules_html, general, live_js)
