#!/usr/bin/env python3
"""Wind X for Windows, Linux and macOS: run next to apply.py before packaging."""
import ast, base64, re
from pathlib import Path
R = Path(__file__).resolve().parent

def sub(f, old, new, count=1):
    p = R / f; s = p.read_text(encoding="utf-8")
    assert old in s, f"{f}: not found: {old[:60]}"
    p.write_text(s.replace(old, new, count), encoding="utf-8")

# same logo as Android, taken from apply.py
line = next(l for l in (R / "apply.py").read_text(encoding="utf-8").splitlines()
            if l.startswith("for _name, _data in "))
logo = ast.literal_eval(line[len("for _name, _data in "):-len(".items():")])["assets/logo.png"]
for name in ("logo.png", "icon-1024.png"):
    (R / "assets" / name).write_bytes(base64.b64decode(logo))

sub("paths.py", 'APP_NAME = "WindBro"', 'APP_NAME = "Wind X"')
p = R / "ui.py"
p.write_text(re.sub(r"\bWindBro(?=[ \"’.])", "Wind X", p.read_text(encoding="utf-8")), encoding="utf-8")
for old in ('"WindBro-windows', '"WindBro-linux', 'f"WindBro-macos'):
    sub("updater.py", old, old.replace("WindBro", "WindX"))

sub("accounts.py", '"warn_mb": 500,', '"warn_mb": 0, "fp": "", "dns": "", "dns_custom": "", "keep": False, '
    '"auto": False, "decoy": "0", "profiles": {},')

sub("config_builder.py", '"tls": {"enabled": True, "server_name": h.hostname, **TLS_OPTIONS[mode]},',
    '"tls": {"enabled": True, "server_name": h.hostname, **TLS_OPTIONS[mode],\n'
    '                    **({"utls": {"enabled": True, "fingerprint": OPTS["fp"]}} if OPTS["fp"] else {})},')
sub("config_builder.py", '{"type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": PROXY_TAG},',
    '({"type": "local", "tag": "dns-remote"} if OPTS["dns"] == "local" else\n'
    '                 {"type": "https" if OPTS["dns"] != "custom" else "tcp", "tag": "dns-remote",\n'
    '                  "server": {"google": "8.8.8.8", "custom": OPTS["dns_custom"] or "1.1.1.1"}.get(OPTS["dns"], "1.1.1.1"),\n'
    '                  "detour": PROXY_TAG}),')
sub("config_builder.py", "def build_config(", 'OPTS = {"fp": "", "dns": "", "dns_custom": ""}\n\n\ndef build_config(')

# one server only, and no warn / test cards
sub("ui.py", "self.selected.tunnel_hostnames, self.creds)", "self.selected.tunnel_hostnames[:1], self.creds)")
s = p.read_text(encoding="utf-8")
a = s.index('            card(ft.Row([ft.Icon(ft.Icons.NOTIFICATIONS_OUTLINED)')
b = s.index('            card(ft.Row([ft.Icon(ft.Icons.SHIELD_OUTLINED),', a)
s = s[:a] + s[b:]
s = s.replace('ft.Text("Anti-filtering"), muted("For mobile data", 11)', 'ft.Text("Anti-Censorship")')
s = s.replace('            row(ft.Icons.NETWORK_CHECK, "Network test", self.network_test),\n', '''            card(self.pick("TLS fingerprint", "fp", {"": "Default", "chrome": "Chrome", "firefox": "Firefox", "randomized": "Random"})),
            card(self.pick("DNS", "dns", {"": "Default", "google": "8.8.8.8", "local": "Local", "custom": "Custom"})),
            card(ft.TextField(label="Custom DNS address", value=self.settings["dns_custom"],
                              on_change=lambda e: self.save("dns_custom", e.control.value.strip()))),
            card(self.switch("Keep connection alive", "keep")),
            card(self.switch("Connect when the app opens", "auto")),
            card(self.pick("Decoy traffic", "decoy", {"0": "Off", "5": "5 MB/h", "20": "20 MB/h", "50": "50 MB/h"})),
            row(ft.Icons.NETWORK_CHECK, "Network test", self.network_test),
''')

# protocol button in place of the account name
s = s.replace('ft.Container(expand=True), self.user_button]),', '''ft.Container(expand=True),
                     ft.PopupMenuButton(content=ft.Text("HTTPS (TCP) ▾", weight=ft.FontWeight.W_600), items=[
                         ft.PopupMenuItem(content="HTTPS (TCP)  ✓")] + [
                         ft.PopupMenuItem(content=ft.Text(n + "   soon", color=MUTED),
                                          on_click=lambda _e, n=n: self.toast(n + ": coming soon"))
                         for n in ("OpenVPN (TCP)", "OpenVPN (UDP)", "Stealth", "WireGuard", "WStunnel", "IKEv2")])]),''')

s = s.replace('    async def toggle(self, _e=None) -> None:\n', '''    # ---------- Wind X ----------
    PER_NETWORK = ("net_mode", "last_mode", "fp", "dns", "dns_custom")

    def save(self, key, value) -> None:
        """Saved at once, and kept as this network's own setting."""
        self.settings.put(key, value)
        name = getattr(self, "network", "")
        if name:
            self.settings.put("profiles", {**self.settings["profiles"],
                                           name: {k: self.settings[k] for k in self.PER_NETWORK}})

    def pick(self, title, key, options):
        box = ft.Dropdown(value=self.settings[key], width=170, dense=True, border_color=LINE,
                          options=[ft.DropdownOption(key=k, text=v) for k, v in options.items()],
                          on_select=lambda e: self.save(key, e.control.value))
        return ft.Row([ft.Text(title, expand=True), box])

    def switch(self, title, key):
        return ft.Row([ft.Text(title, expand=True), ft.Switch(
            value=bool(self.settings[key]), on_change=lambda e: self.save(key, e.control.value))])

    def use_network(self) -> None:
        self.network = wifi_name()
        own = self.settings["profiles"].get(self.network) if self.network else None
        for key, value in (own or {}).items():
            self.settings.put(key, value)
        config_builder.OPTS.update({k: self.settings[k] for k in ("fp", "dns", "dns_custom")})

    async def background(self) -> None:
        if self.settings["auto"]:
            for _ in range(60):
                await asyncio.sleep(1)
                if self.selected:
                    await self.toggle()
                    break
        while True:
            await asyncio.sleep(60)
            if self.state != "connected":
                continue
            try:
                if self.settings["keep"]:
                    await asyncio.to_thread(public_ip_via_tunnel)
                if int(self.settings["decoy"]):
                    url = f"https://speed.cloudflare.com/__down?bytes={int(self.settings['decoy']) * 1048576 // 60}"
                    await asyncio.to_thread(lambda: urllib.request.urlopen(url, timeout=50).read())
            except Exception:  # noqa: BLE001
                log.info("background traffic failed", exc_info=True)

    async def toggle(self, _e=None) -> None:
''')
s = s.replace('        target = ConnectTarget(', '        await asyncio.to_thread(self.use_network)\n        target = ConnectTarget(')
s = s.replace('self.settings.put("net_mode", e.control.value)', 'self.save("net_mode", e.control.value)')
assert "def app(page: ft.Page) -> None:" in s and "self.page.navigation_bar = self.nav\n" in s
s = s.replace("self.page.navigation_bar = self.nav\n", "self.page.navigation_bar = self.nav\n        self.page.run_task(self.background)\n")
s = s.replace("def app(page: ft.Page) -> None:", '''def wifi_name() -> str:
    cmd = (["netsh", "wlan", "show", "interfaces"] if sys.platform == "win32" else
           ["networksetup", "-getairportnetwork", "en0"] if sys.platform == "darwin" else
           ["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"])
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, errors="ignore", timeout=5,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    pattern = {"win32": r"^\\s*SSID\\s*:\\s*(.+)$", "darwin": r"Network: (.+)$"}.get(sys.platform, r"^yes:(.+)$")
    found = re.search(pattern, out, re.M)
    return found.group(1).strip() if found else ""


def app(page: ft.Page) -> None:''')
p.write_text("import re\nimport subprocess\nimport sys\nimport urllib.request\n\nimport config_builder\n" + s
             if not s.startswith(('"""', "from __future__")) else
             s.replace("import asyncio\n", "import asyncio\nimport re\nimport subprocess\nimport sys\nimport urllib.request\nimport config_builder\n", 1),
             encoding="utf-8")
print("Wind X desktop changes applied")

# =====  favourites, network label, fast open, saved addresses, update box  =====
(R / "extras.py").write_text('''"""Small helpers added by Wind X."""
import dataclasses
import json
import socket
import urllib.request

from paths import APP_DIR
from windscribe_api import DataCenter, Location, ProxyHost, Session

SERVERS = APP_DIR / "servers.json"


def save_servers(user, sess, locations):
    """The list shown at the next start. The sign-in key is not written here."""
    try:
        SERVERS.write_text(json.dumps({
            "user": user, "session": dataclasses.asdict(dataclasses.replace(sess, session_auth_hash="")),
            "locations": [dataclasses.asdict(x) for x in locations]}), encoding="utf-8")
    except (OSError, TypeError, ValueError):
        pass


def load_servers(user, key):
    try:
        d = json.loads(SERVERS.read_text(encoding="utf-8"))
        if d["user"] != user:
            return None
        s = d["session"]
        s.update(session_auth_hash=key, alc=tuple(s.get("alc") or ()))
        locations = [Location(**{**x, "datacenters": tuple(
            DataCenter(**{**c, "hosts": tuple(ProxyHost(**h) for h in c["hosts"])})
            for c in x["datacenters"])}) for x in d["locations"]]
        return Session(**s), locations
    except (OSError, ValueError, KeyError, TypeError):
        return None


def has_network():
    """False only when there is no route out at all. Nothing is sent."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 53))
        return True
    except OSError:
        return False


def isp_name():
    for url in ("https://ipwho.is/", "https://ipinfo.io/json"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "WindX"})
            with urllib.request.urlopen(req, timeout=8) as r:
                d = json.load(r)
            conn = d.get("connection")
            name = str((conn.get("isp") if isinstance(conn, dict) else d.get("org")) or "")
            if name.startswith("AS") and " " in name:
                name = name.split(" ", 1)[1]
            low = name.lower()
            if "telecommunication company" in low or "iran telecom" in low:
                return "TCI"
            if name:
                return name
        except (OSError, ValueError, AttributeError):
            continue
    return ""
''', encoding="utf-8")

sub("accounts.py", '"profiles": {},', '"profiles": {}, "fav": [], "isp": {},')

# last addresses that resolved are kept on disk, for when every resolver is blocked
sub("net_utils.py", "def resolve_one(host: str)", '''def _load_known() -> None:
    try:
        saved = json.loads((APP_DIR / "addresses.json").read_text(encoding="utf-8"))
        _KNOWN.update({h: ip for h, ip in saved.items() if netfix.usable(ip)})
    except (OSError, ValueError, AttributeError, TypeError):
        pass


def _keep_known() -> None:
    try:
        (APP_DIR / "addresses.json").write_text(json.dumps(dict(_KNOWN)), encoding="utf-8")
    except OSError:
        pass


def resolve_one(host: str)''')
sub("net_utils.py", "    if ip:\n        _KNOWN[host] = ip\n    return ip or _KNOWN.get(host)",
    "    if ip:\n        if _KNOWN.get(host) != ip:\n            _KNOWN[host] = ip\n            _keep_known()\n"
    "        return ip\n    if not _KNOWN:\n        _load_known()\n    return _KNOWN.get(host)")
sub("net_utils.py", "import netfix", "import json\nimport netfix\nfrom paths import APP_DIR")

U = "ui.py"
sub(U, "from version import VERSION as APP_VERSION\n",
    "from version import VERSION as APP_VERSION\nimport dataclasses\nimport time\nfrom extras import has_network, isp_name, load_servers, save_servers\n")

# favourites
sub(U, 'items.sort(key=lambda it: (self.pings.get(it[1].id) or float("inf"), it[0]))',
    'items.sort(key=lambda it: (it[1].id not in self.settings["fav"],\n                                       self.pings.get(it[1].id) or float("inf"), it[0]))')
sub(U, '                            color=BAD if dc.id in self.pings and not ms else MUTED)]),\n',
    '                            color=BAD if dc.id in self.pings and not ms else MUTED),\n'
    '                    ft.IconButton(ft.Icons.STAR if dc.id in self.settings["fav"] else ft.Icons.STAR_BORDER,\n'
    '                                  icon_size=18, tooltip="Favorite", on_click=lambda _e, i=dc.id: self.toggle_fav(i))]),\n')
sub(U, "    def show_ranking(self, _e=None) -> None:\n", '''    def toggle_fav(self, dc_id) -> None:
        self.settings.put("fav", [i for i in self.settings["fav"] if i != dc_id]
                          + ([] if dc_id in self.settings["fav"] else [dc_id]))
        self.render_ranking()

    def show_ranking(self, _e=None) -> None:
''')

# update box: "Update now" with "Later" under it
sub(U, "self.update_text = ft.Text(size=13, expand=True)", 'self.update_text = ft.Text(size=13)\n        self.later = ""')
sub(U, 'self.update_btn = ft.FilledButton("Update", on_click=self.install_update)',
    'self.update_btn = ft.FilledButton("Update now", bgcolor=ACCENT, on_click=self.install_update)\n'
    '        self.later_btn = ft.TextButton(content=ft.Text("Later", color=MUTED), on_click=self.update_later)')
sub(U, "self.update_bar = card(ft.Row([self.update_text, self.update_btn]), highlight=True, visible=False,",
    "self.update_bar = card(ft.Column([self.update_text, self.update_btn, self.later_btn],\n"
    "                                        horizontal_alignment=ft.CrossAxisAlignment.CENTER, tight=True),\n"
    "                               highlight=True, visible=False,")
sub(U, 'self.update_text.value = f"Version {found.version} is available"\n            self.update_bar.visible = True',
    'self.update_text.value = f"New update available: {found.version}"\n            self.update_bar.visible = self.later != found.version')
sub(U, "    async def check_updates_clicked(self, _e=None) -> None:\n", '''    def update_later(self, _e=None) -> None:
        self.later = self.release.version if self.release else ""
        self.update_bar.visible = False
        self.page.update()

    async def check_updates_clicked(self, _e=None) -> None:
        self.later = ""
''')
sub("updater.py", "https://api.github.com/repos/{REPO}/releases/latest", "https://api.github.com/repos/PouyaLabs/WindX/releases/latest")

# network name and ISP under the protocol button; frozen while connected
sub(U, "        self.user_button = ft.TextButton(\"\", on_click=self.show_accounts)\n",
    "        self.user_button = ft.TextButton(\"\", on_click=self.show_accounts)\n"
    "        self.net_title = muted()\n        self.net_detail = muted()\n")
sub(U, '"WStunnel", "IKEv2")])]),\n', '"WStunnel", "IKEv2")])]),\n'
    '             ft.Row([ft.Column([self.net_title, self.net_detail], spacing=0,\n'
    '                               horizontal_alignment=ft.CrossAxisAlignment.END)], alignment=ft.MainAxisAlignment.END),\n')
sub(U, "        page.run_task(self.watch_updates)\n", "        page.run_task(self.watch_updates)\n        page.run_task(self.network_label)\n")
sub(U, "    async def toggle(self, _e=None) -> None:\n", '''    async def network_label(self) -> None:
        asked: dict = {}
        while True:
            try:
                if self.state not in ACTIVE:
                    title, detail = "Offline", ""
                    if await asyncio.to_thread(has_network):
                        title = await asyncio.to_thread(wifi_name) or "Network"
                        detail = self.settings["isp"].get(title, "")
                        if time.monotonic() - asked.get(title, -1e9) >= (1800 if detail else 60):
                            asked[title] = time.monotonic()
                            found = await asyncio.to_thread(isp_name)
                            if found and self.state not in ACTIVE:
                                detail = found
                                self.settings.put("isp", {**self.settings["isp"], title: found})
                    if self.state not in ACTIVE:
                        self.net_title.value, self.net_detail.value = title, detail
                        self.page.update()
            except Exception:  # noqa: BLE001
                log.info("network label failed", exc_info=True)
            await asyncio.sleep(10)

    async def refresh_saved(self, work) -> None:
        """Bring the saved list up to date without making anyone wait."""
        owner, delay = self.sess.username, 5
        while self.sess and self.sess.username == owner:
            try:
                result = await asyncio.to_thread(work)
            except NetworkError as e:
                log.info("refresh later: %s", e)
                await asyncio.sleep(delay)
                delay = min(delay * 2, 600)
                continue
            except Exception:  # noqa: BLE001
                log.exception("Could not refresh the session")
                return self.toast("Couldn’t refresh your account. Sign in again if connecting fails.")
            if result and self.sess and self.sess.username == owner:
                sess, creds, locations = result
                self.sess, self.creds = sess, creds
                self.codes = {loc.name: loc.country_code for loc in locations}
                self.show_account(sess, self.usable_locations(sess, locations))
                self.render_ranking()
                self.page.update()
            return

    async def toggle(self, _e=None) -> None:
''')

# open at once with the saved list
sub(U, "            return sess, creds, self.api.get_server_list(sess)\n        self.retry_btn.visible = False\n",
    '''            locations = self.api.get_server_list(sess)
            save_servers(stored.username, sess, locations)
            return sess, creds, locations
        self.retry_btn.visible = False
        try:
            stored = self.store.load()
            cached = load_servers(stored.username, stored.session_auth_hash) if stored else None
            if cached and self.usable_locations(*cached):
                self.signed_in(cached[0], ProxyCreds(stored.proxy_username, stored.proxy_password), cached[1])
                self.page.run_task(self.refresh_saved, work)
                return
        except Exception:  # noqa: BLE001  (fall back to the normal start)
            log.exception("Could not open the saved list")
''')
print("Wind X desktop extras applied")
