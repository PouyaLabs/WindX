from __future__ import annotations

import asyncio
import logging
import os
import queue
import webbrowser

import flet as ft

from captcha import show_captcha
from engine import Engine, reset_network
from fetch_engine import VERSION, download_engine
import netfix
from net_utils import best_latency_async, intercepted, public_ip_via_tunnel
from paths import APP_NAME, DOMAIN_CACHE, ENGINE_EXE, ICON_PATH, LOG_DIR, LOGO_PATH
from platform_utils import MAC, WINDOWS, tun_counters
from style import ACCENT, BAD, INK, LINE, MUTED, PAPER, RAISED, WARN, card, heading, muted, rule, theme
from version import VERSION as APP_VERSION
import updater
from secrets_store import SecretStore, StoredSecrets
from tray import TrayIcon
import single_instance
import last_location
from windscribe_api import ApiError, NetworkError, ProxyCreds, WindscribeApi
from multi_account import MultiAccountMixin
from arm_ui import ArmScreensMixin
from protocol_ui import ProtocolMixin

log = logging.getLogger("ui")
ACTIVE = ("connecting", "connected", "reconnecting")
STATES = {  # title, ring colour
    "idle": ("Not connected", LINE),
    "connecting": ("Connecting", LINE),
    "connected": ("Connected", ACCENT),
    "reconnecting": ("Not protected", WARN),
    "error": ("Couldn’t connect", BAD),
}


def fmt_speed(bps: float) -> str:
    for unit in ("B/s", "KB/s", "MB/s"):
        if bps < 1024:
            return f"{bps:.0f} {unit}"
        bps /= 1024
    return f"{bps:.1f} GB/s"


class App(MultiAccountMixin, ArmScreensMixin, ProtocolMixin):
    def __init__(self, page: ft.Page) -> None:
        self.page = page
        self.q: queue.Queue = queue.Queue()  # messages from the engine and tray threads
        self.api = WindscribeApi(domain_cache=DOMAIN_CACHE)
        self.store = SecretStore()
        self.engine = Engine(on_event=lambda kind, msg="": self.q.put((kind, msg)))
        self.sess = self.creds = self.selected = self.active = self.country = None
        self.usable: dict = {}
        self.codes: dict = {}  # country name -> two-letter code
        self.pings: dict = {}
        self.state = "idle"
        self.attempt = 0
        self.scan_task = None
        self.scan_id = 0  # results from an older scan are ignored
        self.scanning = False
        self.scanned = 0
        self.picked = False  # True once the person chooses a server themselves
        self.downloading = False
        self.release = None  # a newer version waiting to be installed
        self.updating = False

        self.init_accounts()
        self.init_protocols()
        page.title = APP_NAME
        page.window.width, page.window.height = 400, 780
        page.window.resizable = page.window.maximizable = False
        page.window.prevent_close = True  # so we can disconnect before the window goes
        page.window.on_event = self.on_window
        font = "Segoe UI" if WINDOWS else None
        page.theme, page.dark_theme = theme(False, font), theme(True, font)
        page.theme_mode = ft.ThemeMode.DARK if self.settings["dark"] else ft.ThemeMode.LIGHT
        page.padding = ft.Padding.symmetric(horizontal=22, vertical=16)
        page.horizontal_alignment = ft.CrossAxisAlignment.STRETCH  # screens fill the width, so they center
        self.build()
        self.tray = TrayIcon(lambda: self.q.put(("show", "")), lambda: self.q.put(("quit", "")))
        single_instance.watch(lambda: self.q.put(("show", "")))
        page.run_task(self.restore)
        page.run_task(self.apply_icon)
        page.run_task(self.poll)
        page.run_task(self.speed)
        page.run_task(self.monitor)
        page.run_task(self.meter)
        page.run_task(self.watch_updates)

    async def apply_icon(self) -> None:
        """Set after the first screen is up, so a problem with the icon can't stop the app loading."""
        await asyncio.sleep(1)
        if not ICON_PATH.is_file() or not WINDOWS:
            return
        try:
            self.page.window.icon = str(ICON_PATH)
            self.page.update()
        except Exception:  # noqa: BLE001
            log.exception("Could not set the window icon")

    # ---------- layout ----------
    def logo(self, size: int) -> ft.Control:
        src = LOGO_PATH.read_bytes() if LOGO_PATH.is_file() else b""
        if not src:
            return ft.Container(width=size, height=size)
        return ft.Container(ft.Image(src=src, width=size, height=size), border_radius=size // 4,
                            clip_behavior=ft.ClipBehavior.ANTI_ALIAS, width=size, height=size)

    def build(self) -> None:
        self.build_arm()  # accounts and tools screens, data-left widgets
        self.build_login()
        self.build_home()
        self.build_servers()
        self.build_settings()
        self.busy = ft.Container(ft.ProgressRing(width=28, height=28, stroke_width=2),
                                 alignment=ft.Alignment.CENTER, expand=True)
        self.tabs = (self.main, self.ranking, self.accounts_screen, self.settings_screen)
        self.screens = (self.busy, self.login, *self.tabs, self.tools_screen)
        self.nav = ft.NavigationBar(
            selected_index=0, on_change=self.nav_changed, bgcolor=ft.Colors.SURFACE, visible=False,
            indicator_color=ft.Colors.TRANSPARENT, elevation=0,
            destinations=[
                ft.NavigationBarDestination(icon=ft.Icons.SHIELD_OUTLINED, selected_icon=ft.Icons.SHIELD, label="Home"),
                ft.NavigationBarDestination(icon=ft.Icons.PUBLIC, label="Servers"),
                ft.NavigationBarDestination(icon=ft.Icons.GROUP_OUTLINED, selected_icon=ft.Icons.GROUP, label="Accounts"),
                ft.NavigationBarDestination(icon=ft.Icons.TUNE, label="Settings")])
        self.page.navigation_bar = self.nav
        self.page.add(*self.screens)
        for c in self.screens:
            c.visible = c is self.busy
        self.set_state("idle")

    def build_login(self) -> None:
        field = dict(width=320, border_radius=12, border_color=LINE)
        self.in_user = ft.TextField(label="Username", **field)
        self.in_pass = ft.TextField(label="Password (never saved)", password=True,
                                    can_reveal_password=True, on_submit=self.sign_in, **field)
        self.in_2fa = ft.TextField(label="2FA code (if enabled)", on_submit=self.sign_in, **field)
        self.in_btn = ft.FilledButton("Sign in", width=320, height=46, on_click=self.sign_in)
        self.in_err = ft.Text(color=BAD, text_align=ft.TextAlign.CENTER, selectable=True)
        self.retry_btn = ft.OutlinedButton("Try saved sign-in again", icon=ft.Icons.REFRESH, width=320,
                                           visible=False, on_click=self.restore)
        self.login = ft.Column(
            [self.logo(72), ft.Text(APP_NAME, size=28, weight=ft.FontWeight.W_600),
             muted("Sign in with your Windscribe account", 13),
             self.in_user, self.in_pass, self.in_2fa, self.in_btn, self.in_err, self.retry_btn,
             ft.TextButton("Saved accounts", icon=ft.Icons.GROUP_OUTLINED, on_click=self.show_accounts)],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER, alignment=ft.MainAxisAlignment.CENTER,
            spacing=14, expand=True, scroll=ft.ScrollMode.AUTO)

    def build_home(self) -> None:
        # the button: a thin ring with one dot on it, like the logo; nothing moves unless connecting
        self.power_icon = ft.Icon(ft.Icons.POWER_SETTINGS_NEW, size=48)
        self.ring = ft.Container(width=188, height=188, border_radius=94, left=4, top=4)
        self.spinner = ft.ProgressRing(width=188, height=188, left=4, top=4, stroke_width=2,
                                       color=ACCENT, visible=False)
        self.core = ft.Container(self.power_icon, width=144, height=144, border_radius=72, left=26, top=26,
                                 alignment=ft.Alignment.CENTER, ink=True, on_click=self.toggle,
                                 tooltip="Connect or disconnect")
        self.dot = ft.Container(width=12, height=12, border_radius=6, left=158.5, top=158.5)
        power = ft.Stack([self.ring, self.spinner, self.core, self.dot], width=196, height=196)

        self.title = ft.Text(size=20, weight=ft.FontWeight.W_600)
        self.info = muted(text_align=ft.TextAlign.CENTER, max_lines=3, selectable=True)
        self.download_btn = ft.OutlinedButton("Download sing-box", icon=ft.Icons.DOWNLOAD,
                                              on_click=self.download, visible=False)
        self.button = ft.OutlinedButton("Switch to selected server", on_click=self.toggle, visible=False)

        self.loc_code = ft.Text("", size=12, weight=ft.FontWeight.W_700)
        self.loc_name = ft.Text("Choose a server", size=15, weight=ft.FontWeight.W_600)
        self.loc_city = muted()
        self.loc_ping = muted()
        location = ft.Container(ft.Row([
            ft.Container(self.loc_code, width=40, height=30, border_radius=8, alignment=ft.Alignment.CENTER,
                         border=ft.Border.all(1, LINE)),
            ft.Column([self.loc_name, self.loc_city], spacing=0, expand=True),
            self.loc_ping, ft.Icon(ft.Icons.CHEVRON_RIGHT, color=MUTED)]),
            padding=ft.Padding.symmetric(vertical=12), ink=True, on_click=self.show_ranking)

        data = ft.Container(ft.Column([
            ft.Row([muted("Data left"), ft.Container(expand=True), self.quota_text]),
            self.quota_bar, self.quota_note], spacing=8),
            padding=ft.Padding.symmetric(vertical=12), ink=True, tooltip="Check now",
            on_click=lambda _e: self.check_now.set())

        self.down_text = ft.Text("0 B/s", size=15, weight=ft.FontWeight.W_600)
        self.up_text = ft.Text("0 B/s", size=15, weight=ft.FontWeight.W_600)
        speeds = ft.Container(ft.Row([
            ft.Column([muted("Download"), self.down_text], spacing=2, expand=True),
            ft.Column([muted("Upload"), self.up_text], spacing=2, expand=True)]),
            padding=ft.Padding.symmetric(vertical=12))

        self.user_button = ft.TextButton("", on_click=self.show_accounts)
        self.update_text = ft.Text(size=13, expand=True)
        self.update_btn = ft.FilledButton("Update", on_click=self.install_update)
        self.update_bar = card(ft.Row([self.update_text, self.update_btn]), highlight=True, visible=False,
                               padding=10)
        self.main = ft.Column(
            [ft.Row([self.logo(30), ft.Text(APP_NAME, size=17, weight=ft.FontWeight.W_600),
                     ft.Container(expand=True), self.user_button]),
             self.update_bar, ft.Container(height=12), power, ft.Container(height=4),
             self.title, self.info, self.download_btn, self.button, ft.Container(height=8),
             ft.Column([rule(), location, rule(), data, rule(), speeds, rule()], spacing=0,
                       horizontal_alignment=ft.CrossAxisAlignment.STRETCH)],
            horizontal_alignment=ft.CrossAxisAlignment.CENTER, spacing=6, expand=True,
            scroll=ft.ScrollMode.AUTO, visible=False)

    def build_servers(self) -> None:
        self.search = ft.TextField(hint_text="Country or city", prefix_icon=ft.Icons.SEARCH,
                                   border_radius=12, border_color=LINE, dense=True,
                                   on_change=lambda _e: self.render_ranking())
        self.scan_text = muted()
        self.scan_bar = ft.ProgressBar(bar_height=3, color=ACCENT, bgcolor=LINE, visible=False)
        self.scan_btn = ft.IconButton(ft.Icons.SPEED, tooltip="Measure ping again", on_click=self.start_scan)
        self.ranked = ft.ListView(expand=True, spacing=0)  # builds only what is on screen
        self.ranking = ft.Column(
            [heading("Servers", self.scan_btn), self.search, self.scan_text, self.scan_bar, self.ranked],
            horizontal_alignment=ft.CrossAxisAlignment.STRETCH, spacing=8, expand=True, visible=False)

    def build_settings(self) -> None:
        def row(icon, title, on_click, color=None):
            return card(ft.Row([ft.Icon(icon, color=color), ft.Text(title, expand=True),
                                ft.Icon(ft.Icons.CHEVRON_RIGHT, color=MUTED)]), ink=True, on_click=on_click)

        self.profile_name = ft.Text(size=16, weight=ft.FontWeight.W_600)
        self.profile_data = muted()
        self.check_btn = ft.TextButton("Check now", on_click=self.check_updates_clicked)
        mode = ft.Dropdown(value=self.settings["net_mode"], width=170, dense=True, border_color=LINE,
                           options=[ft.DropdownOption(key=k, text=v) for k, v in netfix.LABELS.items()],
                           on_select=self.set_net_mode)
        self.protocol_text = muted(self.protocol_label(), 11)
        items = [
            heading("Settings"),
            card(ft.Column([self.profile_name, self.profile_data], spacing=2)),
            card(ft.Row([ft.Icon(ft.Icons.DARK_MODE_OUTLINED), ft.Text("Dark theme", expand=True),
                         ft.Switch(value=bool(self.settings["dark"]), on_change=self.theme)])),
            card(ft.Row([ft.Icon(ft.Icons.NOTIFICATIONS_OUTLINED), ft.Text("Warn below", expand=True),
                         self.warn_at])),
            card(ft.Row([ft.Icon(ft.Icons.SHIELD_OUTLINED),
                         ft.Column([ft.Text("Anti-filtering"), muted("For mobile data", 11)],
                                   spacing=0, expand=True), mode])),
            card(ft.Row([ft.Icon(ft.Icons.SWAP_HORIZ),
                         ft.Column([ft.Text("Protocol (automatic)"), self.protocol_text], spacing=0, expand=True),
                         ft.TextButton("Test again", on_click=self.retest_clicked)])),
            row(ft.Icons.NETWORK_CHECK, "Network test", self.network_test),
            row(ft.Icons.FOLDER_OUTLINED, "Open log folder", self.open_logs),
        ]
        if WINDOWS:
            items += [row(ft.Icons.RESTART_ALT, "Reset network", self.reset),
                      row(ft.Icons.BUILD_OUTLINED, "Windscribe app tools", self.show_tools)]
        items += [
            row(ft.Icons.LOGOUT, "Sign out", self.confirm_sign_out, BAD),
            card(ft.Row([ft.Text(f"Version {APP_VERSION}", expand=True), self.check_btn])),
            muted("With the HTTPS proxy protocol only TCP is carried: games and calls (UDP) are blocked.",
                  11, text_align=ft.TextAlign.CENTER),
        ]
        self.settings_screen = ft.Column(items, horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                                         spacing=10, expand=True, scroll=ft.ScrollMode.AUTO, visible=False)

    def screen(self, which) -> None:
        for c in self.screens:
            c.visible = c is which
        # the tabs only make sense once signed in (Accounts is also reachable before)
        self.nav.visible = self.sess is not None and which in (*self.tabs, self.tools_screen)
        if which in self.tabs:
            self.nav.selected_index = self.tabs.index(which)
        self.page.update()

    def nav_changed(self, e) -> None:
        index = e.control.selected_index
        (self.go_home, self.show_ranking, self.show_accounts, self.show_settings)[index]()

    def go_home(self, _e=None) -> None:
        self.screen(self.main)

    def show_settings(self, _e=None) -> None:
        self.screen(self.settings_screen)

    def open_logs(self, _e=None) -> None:
        try:
            if WINDOWS:
                os.startfile(LOG_DIR)  # noqa: S606
            else:
                import subprocess
                subprocess.Popen(["open" if MAC else "xdg-open", str(LOG_DIR)])
        except OSError:
            self.toast(f"The logs are in {LOG_DIR}")

    def confirm_sign_out(self, _e=None) -> None:
        def yes(_e):
            self.page.pop_dialog()
            self.page.run_task(self.sign_out)

        self.page.show_dialog(ft.AlertDialog(
            title=ft.Text("Sign out of this account?"),
            content=ft.Text("To use another account you don’t need to sign out: open Accounts."),
            actions=[ft.TextButton("Cancel", on_click=lambda _e: self.page.pop_dialog()),
                     ft.FilledButton("Sign out", on_click=yes)]))

    def login_error(self, text: str) -> None:
        self.in_btn.disabled, self.in_btn.content = False, "Sign in"
        self.in_err.value = text
        self.screen(self.login)

    # ---------- updates ----------
    async def watch_updates(self) -> None:
        await asyncio.sleep(5)
        while True:
            await self.check_updates()
            await asyncio.sleep(6 * 3600)

    async def check_updates(self) -> bool:
        found = await asyncio.to_thread(updater.check)
        if found and not self.updating:
            first = not self.release or self.release.version != found.version
            self.release = found
            self.update_text.value = f"Version {found.version} is available"
            self.update_bar.visible = True
            self.page.update()
            if first:
                self.tray.notify("Update available", f"WindBro {found.version} is ready to install.")
        return bool(found)

    async def check_updates_clicked(self, _e=None) -> None:
        if await self.check_updates():
            self.go_home()
        else:
            self.toast("No newer version found.")

    async def install_update(self, _e=None) -> None:
        rel = self.release
        if not rel or self.updating:
            return
        if not updater.can_self_update():  # running from source, or a folder we can't write to
            webbrowser.open(rel.page)
            return self.toast("WindBro can’t replace itself from this folder, so the download page was opened.")
        self.updating = self.update_btn.disabled = True
        self.update_text.value = "Downloading…"
        self.page.update()
        try:
            await asyncio.to_thread(updater.install, rel, lambda pct: self.q.put(("update", pct)))
        except Exception as e:  # noqa: BLE001
            log.exception("Update failed")
            self.updating = self.update_btn.disabled = False
            self.update_text.value = f"Version {rel.version} is available"
            return self.toast(f"Update failed: {e}")
        self.q.put(("quit", ""))  # disconnect cleanly; the new copy is waiting for us to leave

    # ---------- sign-in ----------
    async def sign_in(self, _e=None) -> None:
        user, pw = (self.in_user.value or "").strip(), self.in_pass.value or ""
        if self.in_btn.disabled:
            return
        if not user or not pw:
            return self.login_error("Enter your username and password.")
        code = (self.in_2fa.value or "").strip() or None
        self.in_btn.disabled, self.in_btn.content, self.in_err.value = True, "Signing in…", ""
        self.page.update()
        try:
            tok = await asyncio.to_thread(self.api.request_auth_token, user, pw)
        except Exception as e:  # noqa: BLE001
            log.exception("Sign-in failed")
            return self.login_error(str(e))
        if not tok.captcha:
            return await self.finish(user, pw, tok.token, None, None, None, code)
        show_captcha(self.page, tok.captcha,
                     lambda sol, xs, ys: self.page.run_task(self.finish, user, pw, tok.token, sol, xs, ys, code),
                     lambda: self.login_error("Sign-in cancelled."))

    async def finish(self, user, pw, token, solution, xs, ys, code) -> None:
        def work():
            sess = self.api.create_session(user, pw, token, solution, xs, ys, code)
            if not sess.session_auth_hash:
                raise ApiError("Sign-in returned no session.")
            creds = self.api.get_server_credentials(sess.session_auth_hash)
            self.store_session(sess, creds, user)
            return sess, creds, self.api.get_server_list(sess)
        try:
            result = await asyncio.to_thread(work)
        except Exception as e:  # noqa: BLE001
            log.exception("Sign-in failed")
            return self.login_error(str(e))
        self.signed_in(*result)

    def store_session(self, sess, creds, user: str = "") -> None:
        self.store.save(StoredSecrets(sess.username or user, sess.session_auth_hash,
                                      creds.username, creds.password))

    async def restore(self, _e=None) -> None:
        def work():
            stored = self.store.load()
            if not stored:
                return None
            sess = self.api.get_session(stored.session_auth_hash)
            try:
                creds = self.api.get_server_credentials(stored.session_auth_hash)
            except ApiError:
                creds = ProxyCreds(stored.proxy_username, stored.proxy_password)
            return sess, creds, self.api.get_server_list(sess)
        self.retry_btn.visible = False
        self.screen(self.busy)
        # The network is often not ready just after start-up, so wait and try again.
        for delay in (3, 5, 10, 20, None):
            try:
                result = await asyncio.to_thread(work)
                break
            except NetworkError as e:
                log.warning("Could not restore session: %s", e)
                if delay is None:
                    self.retry_btn.visible = True
                    return self.login_error("Can’t reach Windscribe. Your sign-in is still saved.")
                await asyncio.sleep(delay)
            except Exception as e:  # noqa: BLE001 - keep the saved session; only Sign out deletes it
                log.exception("Could not restore session")
                self.retry_btn.visible = True
                return self.login_error(f"Could not restore your session: {e}")
        if result:
            self.signed_in(*result)
        else:
            self.screen(self.login)

    def signed_in(self, sess, creds, locations) -> None:
        self.sess, self.creds = sess, creds
        self.in_btn.disabled, self.in_btn.content, self.in_pass.value = False, "Sign in", ""
        self.codes = {loc.name: loc.country_code for loc in locations}
        self.show_account(sess, self.usable_locations(sess, locations))
        self.pings = {}
        self.screen(self.main)
        if self.usable:
            self.select_last_location()
            self.start_scan()  # once, when the app opens
        else:
            self.set_state("error", "No servers available for this account.")
        self.account_signed_in(sess, creds)

    @staticmethod
    def usable_locations(sess, locations) -> dict:
        usable = {}
        for loc in locations:
            dcs = [d for d in loc.datacenters if sess.is_premium or not d.pro_only]
            if dcs and (sess.is_premium or not loc.premium_only):
                usable[loc.name] = dcs
        return usable

    def show_account(self, sess, usable: dict) -> None:
        """Fill in who is signed in, and which servers they can use."""
        self.usable = usable
        data = ("unlimited data" if sess.unlimited
                else f"{sess.traffic_used / 1024**3:.2f} of {sess.traffic_max / 1024**3:.0f} GB used")
        self.user_button.content = sess.username
        self.profile_name.value = sess.username
        self.profile_data.value = f"{'Pro' if sess.is_premium else 'Free'}  •  {data}"

    def find(self, country, dc_id):
        return next((d for d in self.usable.get(country, []) if d.id == dc_id), None)

    def select_last_location(self) -> None:
        saved = last_location.load()
        country, dc_id = saved if saved else (None, None)
        dc = self.find(country, dc_id)
        if dc:
            self.picked = True  # so the ping check doesn't move the selection
        else:
            country = next(iter(self.usable))
            dc = self.usable[country][0]
            self.picked = False
        self.select(country, dc)

    async def sign_out(self, _e=None) -> None:
        sess, self.sess = self.sess, None
        self.linked = None
        self.forget_session(sess)
        self.attempt += 1
        self.stop_scan()
        self.set_state("idle")
        self.screen(self.login)
        self.store.clear()
        try:
            await asyncio.to_thread(self.engine.stop)
            if sess:
                await asyncio.to_thread(self.api.delete_session, sess.session_auth_hash)
        except Exception:  # noqa: BLE001
            log.exception("Sign-out cleanup failed")

    # ---------- servers ----------
    def select(self, country, dc) -> None:
        self.country, self.selected = country, dc
        code = self.codes.get(country) or (country or "")[:2]
        self.loc_code.value = code.upper()
        self.loc_name.value = country or "Choose a server"
        self.loc_city.value = dc.display_name if dc else ""
        ms = self.pings.get(dc.id) if dc else None
        self.loc_ping.value = f"{ms} ms" if ms else ""
        self.refresh_button()
        self.render_ranking()
        self.page.update()

    def select_fastest(self) -> None:
        """Preselect the fastest, but never override a choice or move it while connected."""
        found = [(self.pings[d.id], c, d) for c, dcs in self.usable.items() for d in dcs if self.pings.get(d.id)]
        if found and not self.picked and self.state not in ACTIVE:
            _ms, country, dc = min(found, key=lambda f: f[0])
            self.select(country, dc)

    # ---------- ping check ----------
    def ping_label(self, dc_id) -> str:
        if dc_id not in self.pings:
            return ""
        ms = self.pings[dc_id]
        return f"{ms} ms" if ms else "no reply"

    def start_scan(self, _e=None) -> None:
        if self.state in ACTIVE:  # through the tunnel the numbers would be meaningless
            return
        self.stop_scan()
        self.scanning, self.scanned, self.pings = True, 0, {}
        intercepted.clear()
        self.scan_task = self.page.run_task(self.scan, self.scan_id)
        self.render_ranking()

    def stop_scan(self) -> None:
        self.scan_id += 1
        self.scanning = False
        if self.scan_task:
            self.scan_task.cancel()
        self.render_ranking()

    async def scan(self, scan_id: int) -> None:
        dcs = [d for group in self.usable.values() for d in group]
        limit = asyncio.Semaphore(8)  # keeps the app responsive and the timings honest

        async def one(d):
            async with limit:
                try:
                    ms = await best_latency_async(d.tunnel_hostnames)
                except Exception:  # noqa: BLE001
                    log.exception("Ping failed for %s", d.display_name)
                    ms = None
            if scan_id != self.scan_id:
                return
            self.pings[d.id] = ms
            self.scanned += 1

        work = asyncio.gather(*(one(d) for d in dcs))
        work.add_done_callback(lambda f: f.cancelled() or f.exception())  # quiet when stopped early
        try:
            while not work.done():  # redraw a few times a second, not once per server
                await asyncio.wait([work], timeout=0.7)
                if scan_id == self.scan_id:
                    self.scanning = not work.done()
                    if work.done():
                        self.select_fastest()
                    self.render_ranking()
            if intercepted and scan_id == self.scan_id:
                ip, local = intercepted[0]
                log.warning("Something on this PC is intercepting connections (%d seen). "
                            "Example: server %s, local address %s", len(intercepted), ip, local)
        finally:
            work.cancel()

    def render_ranking(self) -> None:
        total = sum(len(dcs) for dcs in self.usable.values())
        active = self.state in ACTIVE
        if active:
            self.scan_text.value = "Pings are from before connecting."
        elif self.scanning:
            self.scan_text.value = f"Checking servers: {self.scanned} of {total}"
        else:
            replied = sum(1 for ms in self.pings.values() if ms)
            self.scan_text.value = f"{replied} of {total} servers replied"
        if intercepted and not active:
            self.scan_text.value += ". A VPN or filter on this computer may distort pings."
        self.scan_bar.visible = self.scanning
        self.scan_bar.value = self.scanned / total if total else 0
        self.scan_btn.disabled = self.scanning or active
        if self.ranking.visible:  # the list is only rebuilt while someone can see it
            q = (self.search.value or "").strip().lower()
            items = [(c, d) for c, dcs in self.usable.items() for d in dcs
                     if q in c.lower() or q in d.display_name.lower()]
            items.sort(key=lambda it: (self.pings.get(it[1].id) or float("inf"), it[0]))
            self.ranked.controls = [self.ranked_row(c, d) for c, d in items]
            self.page.update()

    def ranked_row(self, country: str, dc) -> ft.Container:
        chosen = self.selected is not None and dc.id == self.selected.id
        ms = self.pings.get(dc.id)
        return ft.Container(
            ft.Row([ft.Container(width=3, height=30, border_radius=2,
                                 bgcolor=ACCENT if chosen else ft.Colors.TRANSPARENT),
                    ft.Column([ft.Text(country, size=14, weight=ft.FontWeight.W_600),
                               muted(dc.display_name)], spacing=0, expand=True),
                    ft.Text(self.ping_label(dc.id), size=12,
                            color=BAD if dc.id in self.pings and not ms else MUTED)]),
            padding=ft.Padding.symmetric(vertical=9), border=ft.Border.only(bottom=ft.BorderSide(1, LINE)),
            data=(country, dc), ink=True, on_click=self.pick_ranked)

    def show_ranking(self, _e=None) -> None:
        self.ranking.visible = True
        self.render_ranking()
        self.screen(self.ranking)

    def pick_ranked(self, e) -> None:
        country, dc = e.control.data
        self.picked = True
        self.select(country, dc)
        self.screen(self.main)

    # ---------- connect ----------
    def label(self) -> str:
        return f"{self.country}, {self.selected.display_name}"

    def switching(self) -> bool:
        return self.state == "connected" and self.selected is not None and self.label() != self.active

    async def toggle(self, _e=None) -> None:
        if self.state in ACTIVE and not self.switching():
            self.attempt += 1
            self.set_state("idle")
            await asyncio.to_thread(self.engine.stop)
            return
        if not self.selected or self.downloading or self.testing:
            return
        if not self.settings["protocol"] and ENGINE_EXE.is_file() and self.state not in ACTIVE:
            if not await self.choose_protocol():
                return
        self.attempt += 1
        mine, label = self.attempt, self.label()
        self.active = label
        country, dc_id = self.country, self.selected.id  # the selection can change while connecting
        self.set_state("connecting", label)
        self.stop_scan()
        target = self.make_target(label, self.selected, self.sess, self.creds)
        self.engine.mode_setting, self.engine.mode = self.settings["net_mode"], self.settings["last_mode"]
        try:
            await asyncio.to_thread(self.engine.start, target)
            if mine != self.attempt:  # cancelled while starting
                if self.state == "idle":
                    await asyncio.to_thread(self.engine.stop)
                return
            ip = await asyncio.to_thread(public_ip_via_tunnel)
            if mine == self.attempt:
                last_location.save(country, dc_id)
                self.settings.put("last_mode", self.engine.mode)
                self.linked = (country, dc_id)
                self.check_now.set()
                self.set_state("connected", f"{label}\n{self.protocol_label()}  ·  {ip}")
        except Exception as e:  # noqa: BLE001
            log.exception("Connection failed")
            if mine == self.attempt:
                if not WINDOWS and target.make_tunnel is None:  # one try per password prompt: move on to the next mode
                    following = netfix.MODES[(netfix.MODES.index(self.engine.mode) + 1) % len(netfix.MODES)]
                    self.settings.put("last_mode", following)
                await asyncio.to_thread(self.engine.stop)  # never leave a half-working tunnel
                if ENGINE_EXE.is_file():
                    self.set_state("error", f"{e}\nDetails are in {LOG_DIR}")
                else:
                    self.set_state("error", "sing-box, the connection engine, is not installed.")

    async def download(self, _e=None) -> None:
        if self.downloading:
            return
        self.downloading, mine = True, self.attempt
        self.download_btn.disabled = True
        self.set_state("error", f"Downloading sing-box {VERSION}…")
        try:
            await asyncio.to_thread(download_engine, progress=lambda pct: self.q.put(("progress", pct)))
        except Exception as e:  # noqa: BLE001
            log.exception("Engine download failed")
            if mine == self.attempt:
                self.set_state("error", f"Download failed: {e}")
            return
        finally:
            self.downloading = self.download_btn.disabled = False
            self.page.update()
        if mine == self.attempt:  # nothing else happened meanwhile, so carry on connecting
            await self.toggle()

    async def reset(self, _e=None) -> None:
        self.attempt += 1
        self.set_state("idle", "Resetting network…")
        await asyncio.to_thread(self.engine.stop)
        await asyncio.to_thread(reset_network)
        self.set_state("idle", "Network reset")

    # ---------- state ----------
    def refresh_button(self) -> None:
        self.button.visible = self.switching()

    def set_state(self, state: str, info: str = "") -> None:
        self.state = state
        title, color = STATES[state]
        on = state == "connected"
        self.title.value, self.info.value = title, info
        self.title.color = BAD if state == "error" else None
        self.ring.border = ft.Border.all(1.5, color)
        self.spinner.visible = state in ("connecting", "reconnecting")
        self.dot.bgcolor = ACCENT if state in ("connected", "connecting") else MUTED
        self.core.bgcolor = INK if on else RAISED
        self.core.border = ft.Border.all(1, INK if on else LINE)
        self.power_icon.color = PAPER if on else INK
        self.download_btn.visible = state == "error" and not ENGINE_EXE.is_file()
        if not on:
            self.down_text.value = self.up_text.value = "0 B/s"
        self.refresh_button()
        self.page.update()

    def set_net_mode(self, e) -> None:
        self.settings.put("net_mode", e.control.value)

    async def network_test(self, _e=None) -> None:
        if self.state in ACTIVE:
            return self.toast("Disconnect first, then run the test.")
        hosts = self.selected.tunnel_hostnames if self.selected else []
        self.toast("Testing this network… about half a minute.")
        report = await asyncio.to_thread(netfix.diagnose, hosts)
        path = LOG_DIR / "network-test.txt"
        path.write_text(report, encoding="utf-8")
        dialog = ft.AlertDialog(
            title=ft.Text("Network test"),
            content=ft.Column([ft.Text(report, size=12, selectable=True, font_family="monospace"),
                               muted(f"Saved to {path}", 11)], scroll=ft.ScrollMode.AUTO, tight=True),
            actions=[ft.TextButton("Close", on_click=lambda _e: self.page.pop_dialog())])
        self.page.show_dialog(dialog)

    def theme(self, e) -> None:
        self.settings.put("dark", bool(e.control.value))
        self.page.theme_mode = ft.ThemeMode.DARK if e.control.value else ft.ThemeMode.LIGHT
        self.page.update()

    # ---------- window, tray, timers ----------
    def on_window(self, e) -> None:
        if e.type == ft.WindowEventType.CLOSE:
            self.q.put(("quit", ""))  # same clean shutdown as tray Quit

    async def poll(self) -> None:
        while True:
            await asyncio.sleep(0.2)
            while not self.q.empty():
                kind, msg = self.q.get()
                if kind == "show":
                    self.page.window.visible = True
                    self.page.update()
                    await self.page.window.to_front()
                elif kind == "quit":
                    await asyncio.to_thread(self.engine.stop)
                    self.tray.stop()
                    await self.page.window.destroy()
                    return
                elif kind == "update":
                    self.update_text.value = f"Downloading… {msg}%"
                    self.update_text.update()
                elif kind == "progress":
                    if self.downloading and self.state == "error":
                        self.info.value = f"Downloading sing-box {VERSION}… {msg}%"
                        self.info.update()
                elif kind == "reconnecting":
                    log.warning(msg)
                    self.set_state("reconnecting", msg)
                    self.check_now.set()  # an exhausted account can be why it dropped
                elif kind == "armlog":
                    self.arm_log(*msg)
                elif kind == "restored":
                    self.set_state("connected", self.active or "")
                elif kind == "lost":
                    log.error("Engine lost: %s", msg)
                    self.set_state("error", f"Engine stopped and could not restart.\n{msg}")

    async def speed(self) -> None:
        last = None
        while True:
            await asyncio.sleep(1)
            if self.state != "connected" or not self.main.visible:
                last = None
                continue
            io = await asyncio.to_thread(tun_counters)
            if io and last:
                self.down_text.value = fmt_speed(max(0, io.bytes_recv - last.bytes_recv))
                self.up_text.value = fmt_speed(max(0, io.bytes_sent - last.bytes_sent))
                self.down_text.update()
                self.up_text.update()
            last = io


def app(page: ft.Page) -> None:
    App(page)
