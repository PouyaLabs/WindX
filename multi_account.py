"""Several accounts in the app: data-left monitor, low-data warning, switching and reconnecting."""
from __future__ import annotations

import asyncio
import logging
import time
import urllib.request

import flet as ft

import last_location
from accounts import Account, Settings, Vault
from config_builder import PROBE_PORT
from net_utils import public_ip_via_tunnel
from paths import DOMAIN_CACHE
from platform_utils import tun_counters
from quota import MB, Usage, find_server, fmt_bytes, poll_interval, remaining
from secrets_store import StoredSecrets
from style import ACCENT, BAD
from windscribe_api import ApiError, NetworkError, ProxyCreds, WindscribeApi

log = logging.getLogger("accounts")


class NeedsSignIn(Exception):
    """The saved session is gone and signing in again needs the person (puzzle or 2FA)."""


class MultiAccountMixin:
    """Mixed into ui.App. Uses its api, store, engine, sess, creds, selected, state and attempt."""

    def init_accounts(self) -> None:
        self.vault = Vault()
        self.settings = Settings()
        self.usage = Usage()
        self.checked_at = 0.0      # when the server last gave a figure
        self.current: Account | None = None
        self.linked = None        # (country, datacenter id) of the live tunnel
        self.warned: set = set()  # accounts already warned about
        self.switching_account = False
        self.check_now = asyncio.Event()
        # If the API can't be reached directly, ask again through the tunnel (the local probe port).
        proxy = f"http://127.0.0.1:{PROBE_PORT}"
        self.api_tunnel = WindscribeApi(
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy})),
            domain_cache=DOMAIN_CACHE)

    def api_call(self, name: str, *args):
        """Blocking: the named WindscribeApi call, direct first, then through the tunnel."""
        try:
            return getattr(self.api, name)(*args)
        except NetworkError:
            if not self.engine.running:
                raise
            return getattr(self.api_tunnel, name)(*args)

    # ---------- keeping the list in step with sign-in / sign-out ----------
    def remember(self, sess, creds, uid: str | None = None) -> Account:
        acc = (self.vault.get(uid) if uid else None) or self.vault.find_user(sess.username) or self.vault.add()
        acc.user = acc.user or sess.username
        acc.session_auth_hash = sess.session_auth_hash
        acc.proxy_username, acc.proxy_password = creds.username, creds.password
        self.note_usage(acc, sess)
        return acc

    def note_usage(self, acc: Account, sess) -> None:
        acc.traffic_used, acc.traffic_max, acc.checked_at = sess.traffic_used, sess.traffic_max, time.time()
        self.vault.save()

    def forget_session(self, sess) -> None:
        """Sign out deletes the session on the server, so drop it here too."""
        if sess:
            for acc in self.vault.accounts:
                if acc.session_auth_hash == sess.session_auth_hash:
                    acc.session_auth_hash = acc.proxy_username = acc.proxy_password = ""
            self.vault.save()
        self.current = None
        self.usage.reset()
        self.render_quota()

    def account_signed_in(self, sess, creds) -> None:
        self.current = self.remember(sess, creds)
        self.usage.reset()
        self.show_figure(sess)
        self.check_now.set()

    def open_account(self, acc: Account):
        """Blocking. A live (session, proxy credentials, server list) for a saved account."""
        sess = None
        if acc.session_auth_hash:
            try:
                sess = self.api_call("get_session", acc.session_auth_hash)
            except NetworkError:
                raise
            except ApiError as e:
                log.warning("Saved session of %s was refused: %s", acc.user, e)
                acc.session_auth_hash = ""
                self.vault.save()
        if sess is None:
            if not (acc.user and acc.password):
                raise NeedsSignIn(f"{acc.user or 'This account'}: sign in again on the Accounts screen.")
            tok = self.api_call("request_auth_token", acc.user, acc.password)
            if tok.captcha:  # the puzzle is always solved by the person
                raise NeedsSignIn(f"{acc.user}: Windscribe asks for the puzzle. Sign in on the Accounts screen.")
            sess = self.api_call("create_session", acc.user, acc.password, tok.token)
            if not sess.session_auth_hash:
                raise NeedsSignIn(f"{acc.user}: sign-in returned no session.")
        try:
            creds = self.api_call("get_server_credentials", sess.session_auth_hash)
        except ApiError:
            if not acc.proxy_username:
                raise
            creds = ProxyCreds(acc.proxy_username, acc.proxy_password)
        locations = self.api_call("get_server_list", sess)
        self.remember(sess, creds, acc.uid)
        return sess, creds, locations

    # ---------- monitor ----------
    def threshold(self) -> int:
        return int(self.settings["warn_mb"]) * MB

    async def monitor(self) -> None:
        """Ask the server for the usage figure; the interval shrinks as the limit gets close."""
        while True:
            try:
                await asyncio.wait_for(self.check_now.wait(), poll_interval(self.usage.left(), self.threshold()))
            except asyncio.TimeoutError:
                pass
            self.check_now.clear()
            acc = self.current
            if not self.sess or not acc or self.switching_account:
                continue
            try:
                sess = await asyncio.to_thread(self.api_call, "get_session", self.sess.session_auth_hash)
            except (ApiError, OSError, ValueError) as e:
                log.warning("Could not check the data left: %s", e)
            else:
                if acc is not self.current or not self.sess:
                    continue  # signed out or switched meanwhile
                self.note_usage(acc, sess)
                self.show_figure(sess)
            try:
                await self.check_quota()
            except Exception:  # noqa: BLE001 - the monitor must keep running
                log.exception("Data check failed")

    def show_figure(self, sess) -> None:
        """A fresh figure from the server: the only source of the numbers on screen."""
        self.usage.server(sess.traffic_used, sess.traffic_max)
        self.checked_at = time.time()
        if not sess.unlimited:
            self.profile_data.value = f"{fmt_bytes(sess.traffic_used)} of {fmt_bytes(sess.traffic_max)}"
        self.render_quota()

    async def meter(self) -> None:
        """During heavy use, ask the server sooner than the timer would."""
        last = None
        while True:
            await asyncio.sleep(2)
            io = tun_counters()
            total = max(io.bytes_recv, io.bytes_sent) if io else None
            if (self.state == "connected" and total is not None and last is not None
                    and self.usage.saw_traffic(total - last) and time.time() - self.checked_at >= 10):
                self.usage.traffic = 0
                self.check_now.set()
            last = total

    async def check_quota(self) -> None:
        self.render_quota()
        left = self.usage.left()
        acc = self.current
        if left is None or acc is None:
            return
        if left > self.threshold():
            self.warned.discard(acc.uid)  # renewed or upgraded
            return
        if acc.uid in self.warned:
            return
        self.warned.add(acc.uid)
        text = f"Only {fmt_bytes(left)} left on {acc.user}."
        log.warning(text)
        self.tray.notify("Data is running out", text)
        self.low_data_dialog(text)

    def low_data_dialog(self, text: str) -> None:
        def accounts(_e):
            self.page.pop_dialog()
            self.show_accounts()

        self.page.show_dialog(ft.AlertDialog(
            title=ft.Text("Data is running out"), content=ft.Text(text),
            actions=[ft.TextButton("OK", on_click=lambda _e: self.page.pop_dialog()),
                     ft.FilledButton("Accounts", on_click=accounts)]))

    def toast(self, text: str) -> None:
        self.page.show_dialog(ft.SnackBar(ft.Text(text), duration=ft.Duration(seconds=6)))

    def render_quota(self) -> None:
        left = self.usage.left()
        maximum = self.usage.maximum
        if not self.sess:
            text, value = "", None
        elif maximum is not None and maximum < 0:
            text, value = "Unlimited", None
        elif left is None or not maximum:
            text, value = "…", None
        else:
            text, value = f"{fmt_bytes(left)} of {fmt_bytes(maximum)}", left / maximum
        low = left is not None and left <= self.threshold()
        self.quota_text.value = text
        self.quota_text.color = BAD if low else None
        self.quota_note.value = (f"Updated {time.strftime('%H:%M', time.localtime(self.checked_at))}"
                                 if self.sess and self.checked_at else "")
        self.quota_bar.value = 1 if value is None else value
        self.quota_bar.color = BAD if low else ACCENT
        self.page.update()

    # ---------- switching ----------
    async def switch_account(self, uid: str) -> None:
        """Move to the account the person picked and, if connected, reconnect to the same server."""
        if self.switching_account:
            return
        if self.state == "connecting":
            return self.toast("Wait for the connection to finish first.")
        self.switching_account = True
        try:
            await self._switch(uid)
        finally:
            self.switching_account = False
            self.render_accounts()

    async def _switch(self, uid) -> None:
        current_uid = self.current.uid if self.current else None
        chosen = self.vault.get(uid)
        candidates = [chosen] if chosen and uid != current_uid else []
        reconnect = self.state in ("connected", "reconnecting", "error") and self.linked is not None
        if self.linked and reconnect:
            country, dc_id = self.linked
        else:
            country, dc_id = self.country, self.selected.id if self.selected else None
        old_target, mine = self.engine.target, self.attempt
        problems, moved = [], False

        for acc in candidates:
            try:  # everything is fetched while the old tunnel is still up, to keep the gap short
                sess, creds, locations = await asyncio.to_thread(self.open_account, acc)
            except Exception as e:  # noqa: BLE001
                log.warning("Can't use %s: %s", acc.user, e)
                problems.append(str(e))
                continue
            if mine != self.attempt:
                return  # the person pressed something else
            left = remaining(sess.traffic_used, sess.traffic_max)
            if left == 0:
                problems.append(f"{acc.user}: only {fmt_bytes(left)} left")
                continue
            self.codes.update({loc.name: loc.country_code for loc in locations})
            usable = self.usable_locations(sess, locations)
            name, dc, exact = find_server(usable, country, dc_id)
            if reconnect and dc is None:
                problems.append(f"{acc.user}: this account has no server in {country}")
                continue
            if not reconnect:
                self.use_account(sess, creds, usable, name, dc)
                self.toast(f"Now using {sess.username}.")
                return

            self.attempt += 1
            mine = self.attempt
            label = f"{name}, {dc.display_name}"
            self.set_state("connecting", f"Switching to {sess.username}…\n{label}")
            moved = True
            try:
                await asyncio.to_thread(self.engine.start, self.make_target(label, dc, sess, creds))
                if mine != self.attempt:
                    if self.state == "idle":
                        await asyncio.to_thread(self.engine.stop)
                    return
                ip = await asyncio.to_thread(public_ip_via_tunnel)
            except Exception as e:  # noqa: BLE001
                log.exception("Could not connect with %s", acc.user)
                if mine != self.attempt:
                    return
                problems.append(f"{acc.user}: {e}")
                continue
            if mine != self.attempt:
                return
            self.use_account(sess, creds, usable, name, dc)
            self.active, self.linked = label, (name, dc.id)
            last_location.save(name, dc.id)
            self.set_state("connected", f"{label}\nPublic IP: {ip}")
            note = f"Switched to {sess.username}."
            if not exact:
                note += f" The same city isn't available on it, so connected to {dc.display_name}."
            self.toast(note)
            self.tray.notify("Account switched", note)
            return

        reason = problems[0] if problems else "That account can't be used."
        if moved and old_target:  # the new ones failed after the old tunnel was stopped: bring it back
            try:
                self.set_state("connecting", "Going back to the previous account…")
                await asyncio.to_thread(self.engine.start, old_target)
                if mine != self.attempt:
                    if self.state == "idle":
                        await asyncio.to_thread(self.engine.stop)
                    return
                self.set_state("connected", old_target.label)
            except Exception as e:  # noqa: BLE001
                log.exception("Could not restore the previous connection")
                await asyncio.to_thread(self.engine.stop)
                self.set_state("error", str(e))
        self.toast(f"Couldn’t switch account. {reason}")
        self.tray.notify("Couldn’t switch account", reason)

    def use_account(self, sess, creds, usable, country, dc) -> None:
        """Make this the signed-in account on screen and for the next start."""
        self.sess, self.creds = sess, creds
        self.store.save(StoredSecrets(sess.username, sess.session_auth_hash, creds.username, creds.password))
        self.show_account(sess, usable)
        if dc:
            self.picked = True
            self.select(country, dc)
        elif usable:
            name = next(iter(usable))
            self.select(name, usable[name][0])
        self.account_signed_in(sess, creds)
