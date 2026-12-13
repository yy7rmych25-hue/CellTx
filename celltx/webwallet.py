"""Web wallet for group testing on a LAN: open it from any phone on the same Wi-Fi.

    python3 -m celltx.webwallet --network devnet/network.json --faucet devnet/faucet.key

TEST ONLY. Keys live on THIS computer (encrypted with each person's PIN), not on the
phone, so whoever runs this server is trusted with the test coins. A wallet where the
key never leaves the phone is the next step (Fairhand app).
"""
import argparse
import asyncio
import hashlib
import html
import http.server
import json
import os
import secrets
import socket
import threading
import time
import unicodedata
import urllib.parse

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .config import Network, load_key
from .crypto import KeyPair
from .mnemonic import MnemonicError, generate, keypair
from .net import client_request
from .tx import UNIT
from .wallet import Wallet

FAUCET_GIFT = 100 * UNIT
MAX_TRIES, LOCK_SECONDS = 5, 300
SESSION_SECONDS = 2 * 3600


def fmt(x: int) -> str:
    s = f"{x / UNIT:,.8f}".rstrip("0")
    return s + "0" if s.endswith(".") else s


def short(addr_hex: str) -> str:
    return addr_hex[:4] + "…" + addr_hex[-4:]


# ---- storage: one JSON file, secrets encrypted with the person's PIN -----------------------
class Store:
    def __init__(self, path: str):
        self.path, self.lock = path, threading.RLock()
        self.users = json.load(open(path)) if os.path.exists(path) else {}

    def save(self):
        with self.lock:
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.users, f, indent=1)
            os.replace(tmp, self.path)
            os.chmod(self.path, 0o600)

    @staticmethod
    def _key(pin: str, salt: bytes) -> bytes:
        return hashlib.scrypt(pin.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)

    def add(self, name: str, kp: KeyPair, pin: str):
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        ct = ChaCha20Poly1305(self._key(pin, salt)).encrypt(nonce, kp.secret(), name.encode())
        with self.lock:
            self.users[name] = {"address": kp.address.hex(), "salt": salt.hex(), "nonce": nonce.hex(),
                                "ct": ct.hex(), "history": [], "tries": 0, "locked_until": 0,
                                "local_nonce": 0, "local_head": None, "local_epoch": -1}
            self.save()

    def unlock(self, name: str, pin: str):
        """KeyPair, or an error message. Five wrong PINs lock the name for five minutes."""
        with self.lock:
            u = self.users.get(name)
            if u is None:
                return "ไม่พบชื่อนี้"
            if time.time() < u["locked_until"]:
                return f"ใส่ PIN ผิดหลายครั้ง ลองใหม่ใน {int(u['locked_until'] - time.time()) // 60 + 1} นาที"
            try:
                sec = ChaCha20Poly1305(self._key(pin, bytes.fromhex(u["salt"]))).decrypt(
                    bytes.fromhex(u["nonce"]), bytes.fromhex(u["ct"]), name.encode())
            except Exception:
                u["tries"] += 1
                if u["tries"] >= MAX_TRIES:
                    u["tries"], u["locked_until"] = 0, time.time() + LOCK_SECONDS
                self.save()
                return "PIN ไม่ถูกต้อง"
            u["tries"] = 0
            self.save()
            return KeyPair.from_secret(sec)

    def log(self, name: str, kind: str, amount: int, other: str):
        with self.lock:
            h = self.users[name]["history"]
            h.insert(0, {"t": time.strftime("%d/%m %H:%M"), "kind": kind, "amount": amount, "other": other})
            del h[30:]
            self.save()


# ---- talking to a node ---------------------------------------------------------------------
class Chain:
    def __init__(self, net: Network, node: str = None):
        self.net = net
        self.peer = net.peers[node or next(iter(net.peers))]
        self.lock = threading.Lock()

    def ask(self, msg: dict) -> dict:
        async def go():
            return await client_request(self.peer.host, self.peer.port, msg, self.peer.pubkey)
        return asyncio.run(go())

    def wallet(self, kp: KeyPair, rec: dict) -> tuple:
        """A Wallet positioned after our own not-yet-final transactions, if any."""
        w = Wallet(kp, self.net.params.chain_id, self.net.params.min_fee)
        c = self.ask({"type": "QUERY", "what": "cell", "addr": kp.address.hex()})
        if c["exists"]:
            w.nonce, w.head = c["nonce"], bytes.fromhex(c["head"])
        if rec.get("local_head") and rec["local_nonce"] > w.nonce and c["epoch"] <= rec["local_epoch"] + 20:
            w.nonce, w.head = rec["local_nonce"], bytes.fromhex(rec["local_head"])
        return w, c

    def submit(self, tx, rec: dict, epoch: int):
        r = self.ask({"type": "TX", "tx": tx.to_dict()})
        rec["local_nonce"], rec["local_head"], rec["local_epoch"] = tx.nonce, tx.hash.hex(), epoch
        return r


# ---- pages -------------------------------------------------------------------------------
CSS = """
*{box-sizing:border-box}body{margin:0;background:#F7F5F0;color:#14161B;font:16px/1.5 'IBM Plex Sans Thai',system-ui,sans-serif;font-variant-numeric:tabular-nums}
main{max-width:440px;margin:0 auto;padding:16px 20px 40px;display:flex;flex-direction:column;gap:16px}
h1{margin:0;font-size:22px}h2{margin:0;font-size:16px}a{color:#14161B}
.tag{font-size:12px;font-weight:600;padding:3px 10px;border-radius:999px;background:#F4EAD0;color:#5C430B}
.hero{background:#121A2B;color:#fff;border-radius:24px;padding:20px;display:flex;flex-direction:column;gap:6px;border:1px solid #2C3A57}
.hero .sub{font-size:13px;color:#C3C9D6}.hero .big{font-size:34px;font-weight:700;line-height:1.15}.hero .big span{font-size:16px;color:#E2C27A}
.card{background:#fff;border:1px solid #ECE7DC;border-radius:18px;padding:14px}
.row{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:10px 0;border-bottom:1px solid #ECE7DC;font-size:14px}.row:last-child{border:0}
.muted{color:#4A4F5C;font-size:13px}.in{color:#17694A;font-weight:600}.out{font-weight:600}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.btn{display:flex;align-items:center;justify-content:center;height:54px;border-radius:18px;border:0;font:600 16px inherit;font-family:inherit;text-decoration:none;cursor:pointer;width:100%}
.gold{background:#C9A24A;color:#14161B}.navy{background:#121A2B;color:#fff}.light{background:#fff;border:1px solid #ECE7DC;color:#14161B}
label{font-size:13px;font-weight:600;display:flex;flex-direction:column;gap:6px}
input,select,textarea{height:52px;border:1px solid #ECE7DC;border-radius:16px;background:#fff;padding:0 14px;font:16px inherit;font-family:inherit;color:#14161B;width:100%}
textarea{height:96px;padding:12px 14px}
.warn{background:#F8E3DF;color:#8E2C22;border-radius:16px;padding:12px 14px;font-size:13px}
.note{background:#FBF6E9;border:1px solid #EBDDB4;color:#5C430B;border-radius:16px;padding:10px 14px;font-size:12px}
.ok{background:#E2F0E9;color:#17694A;border-radius:16px;padding:12px 14px;font-size:14px}
.words{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}.words span{background:#F7F5F0;border-radius:12px;padding:8px 10px;font-weight:500}.words i{font-style:normal;font-size:11px;color:#4A4F5C;margin-right:6px}
.addr{font-family:ui-monospace,Menlo,monospace;font-size:15px;font-weight:600;word-break:break-all;line-height:1.6}
"""


def page(title: str, body: str) -> str:
    return f"""<!doctype html><html lang="th"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)} · CTX</title>
<style>{CSS}</style></head><body><main>{body}
<p class="muted" style="text-align:center">CTX เครือข่ายทดสอบ · ไม่มีมูลค่าเงิน · แยกจากเงินกองทุนทุกชนิด</p></main></body></html>"""


def e(s) -> str:
    return html.escape(str(s))


class App:
    def __init__(self, net: Network, store: Store, chain: Chain, faucet: KeyPair = None):
        self.net, self.store, self.chain, self.faucet = net, store, chain, faucet
        self.sessions: dict = {}          # token -> (name, KeyPair, expires)
        self.faucet_rec = {"local_nonce": 0, "local_head": None, "local_epoch": -1}
        self.busy = threading.Lock()      # one chain write at a time keeps nonces in order

    # sessions
    def who(self, cookie: str):
        tok = ""
        for part in (cookie or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "ctx":
                tok = v
        s = self.sessions.get(tok)
        if s and s[2] > time.time():
            return tok, s[0], s[1]
        return None, None, None

    def login(self, name: str, kp: KeyPair) -> str:
        tok = secrets.token_urlsafe(24)
        self.sessions[tok] = (name, kp, time.time() + SESSION_SECONDS)
        return tok

    # routes: each returns (status, headers, body)
    def route(self, method: str, path: str, form: dict, cookie: str):
        tok, name, kp = self.who(cookie)
        if path == "/" and method == "GET":
            return self.redirect("/wallet" if name else "/start")
        if path == "/start":
            return self.ok(self.p_start())
        if path == "/create" and method == "POST":
            return self.create(form)
        if path == "/restore" and method == "POST":
            return self.restore(form)
        if path == "/login" and method == "POST":
            return self.do_login(form)
        if path == "/logout":
            self.sessions.pop(tok, None)
            return self.redirect("/start", clear=True)
        if not name:
            return self.redirect("/start")
        if path == "/wallet":
            return self.ok(self.p_wallet(name, kp, form.get("msg", "")))
        if path == "/send" and method == "GET":
            return self.ok(self.p_send(name))
        if path == "/send" and method == "POST":
            return self.send(name, kp, form)
        if path == "/receive":
            return self.ok(self.p_receive(name, kp))
        return 404, {}, page("ไม่พบหน้า", "<h1>ไม่พบหน้านี้</h1><a href='/'>กลับ</a>")

    def ok(self, body, headers=None):
        return 200, headers or {}, body

    def redirect(self, to, cookie=None, clear=False):
        h = {"Location": to}
        if cookie:
            h["Set-Cookie"] = f"ctx={cookie}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}"
        if clear:
            h["Set-Cookie"] = "ctx=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        return 303, h, ""

    @staticmethod
    def _pin_ok(pin: str) -> bool:
        return len(pin) == 6 and pin.isdigit()

    @staticmethod
    def _name_ok(name: str) -> bool:
        # letters, marks (Thai vowels and tone marks), digits, and a few separators
        return 1 <= len(name) <= 24 and name.strip() == name and \
            all(unicodedata.category(ch)[0] in "LMN" or ch in " _-." for ch in name)

    # ---- start / create / restore / login
    def p_start(self, err: str = "") -> str:
        names = sorted(self.store.users)
        opts = "".join(f"<option>{e(n)}</option>" for n in names)
        login = f"""<form class="card" method="post" action="/login" style="display:flex;flex-direction:column;gap:12px">
<h2>เข้าวอลเล็ตที่มีอยู่</h2>
<label>ชื่อ<select name="name">{opts}</select></label>
<label>PIN 6 หลัก<input name="pin" type="password" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" required></label>
<button class="btn navy">เข้าวอลเล็ต</button></form>""" if names else ""
        return page("เริ่มต้น", f"""
<div style="display:flex;align-items:center;gap:10px"><h1 style="flex:1">วอลเล็ต CTX</h1><span class="tag">เครือข่ายทดสอบ</span></div>
{f'<div class="warn">{e(err)}</div>' if err else ''}
{login}
<form class="card" method="post" action="/create" style="display:flex;flex-direction:column;gap:12px">
<h2>สร้างวอลเล็ตใหม่</h2>
<label>ชื่อที่ใช้ในกลุ่ม<input name="name" maxlength="24" required placeholder="เช่น บี"></label>
<label>ตั้ง PIN 6 หลัก<input name="pin" type="password" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" required></label>
<label>ใส่ PIN อีกครั้ง<input name="pin2" type="password" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" required></label>
<button class="btn gold">สร้างวอลเล็ต</button>
{'<span class="muted">วอลเล็ตใหม่ได้รับ 100 CTX ทดสอบทันที</span>' if self.faucet else ''}</form>
<details class="card"><summary style="font-weight:600;cursor:pointer">กู้วอลเล็ตด้วยคำกู้คืน 12 คำ</summary>
<form method="post" action="/restore" style="display:flex;flex-direction:column;gap:12px;margin-top:12px">
<label>ชื่อที่ใช้ในกลุ่ม<input name="name" maxlength="24" required></label>
<label>คำกู้คืน 12 คำ<textarea name="words" required autocomplete="off" autocapitalize="none" spellcheck="false"></textarea></label>
<label>ตั้ง PIN 6 หลัก<input name="pin" type="password" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" required></label>
<button class="btn light">กู้วอลเล็ต</button></form></details>""")

    def create(self, f):
        name, pin = f.get("name", "").strip(), f.get("pin", "")
        if not self._name_ok(name):
            return self.ok(self.p_start("ชื่อใช้ได้ 1–24 ตัว เป็นตัวอักษรหรือตัวเลข"))
        if name in self.store.users:
            return self.ok(self.p_start("มีชื่อนี้แล้ว เลือกชื่ออื่น"))
        if not self._pin_ok(pin) or pin != f.get("pin2"):
            return self.ok(self.p_start("PIN ต้องเป็นตัวเลข 6 หลัก และใส่ให้ตรงกันทั้งสองช่อง"))
        phrase = generate()
        kp = keypair(phrase)
        self.store.add(name, kp, pin)
        gift = self.gift(kp.address)
        if gift:
            self.store.log(name, "in", FAUCET_GIFT, "faucet")
        tok = self.login(name, kp)
        words = "".join(f"<span><i>{i}</i>{e(w)}</span>" for i, w in enumerate(phrase.split(), 1))
        body = page("คำกู้คืน", f"""
<h1>จดคำกู้คืน 12 คำ</h1>
<p class="muted" style="margin:0">ใช้กู้วอลเล็ตนี้เมื่อลืม PIN หรือย้ายเครื่อง หน้านี้แสดงครั้งเดียว</p>
<div class="card"><div class="words">{words}</div></div>
<div class="warn">จดลงกระดาษเท่านั้น ห้ามถ่ายภาพหน้าจอ ห้ามบอกใคร ใครได้ 12 คำนี้ไป ใช้ CTX ของคุณได้ทั้งหมด</div>
<form method="get" action="/wallet" style="display:flex;flex-direction:column;gap:12px">
<label style="flex-direction:row;align-items:center;font-size:14px;font-weight:500"><input type="checkbox" required style="width:22px;height:22px">ฉันจดทั้ง 12 คำเก็บไว้แล้ว</label>
<button class="btn navy">เริ่มใช้วอลเล็ต</button></form>""")
        return 200, {"Set-Cookie": f"ctx={tok}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}"}, body

    def restore(self, f):
        name, pin = f.get("name", "").strip(), f.get("pin", "")
        if not self._name_ok(name) or name in self.store.users:
            return self.ok(self.p_start("ชื่อนี้ใช้ไม่ได้หรือมีอยู่แล้ว"))
        if not self._pin_ok(pin):
            return self.ok(self.p_start("PIN ต้องเป็นตัวเลข 6 หลัก"))
        try:
            kp = keypair(f.get("words", ""))
        except MnemonicError as ex:
            return self.ok(self.p_start(f"คำกู้คืนไม่ถูกต้อง: {ex}"))
        self.store.add(name, kp, pin)
        return self.redirect("/wallet", cookie=self.login(name, kp))

    def do_login(self, f):
        name = f.get("name", "")
        r = self.store.unlock(name, f.get("pin", ""))
        if isinstance(r, str):
            return self.ok(self.p_start(r))
        return self.redirect("/wallet", cookie=self.login(name, r))

    def gift(self, addr: bytes) -> bool:
        if not self.faucet:
            return False
        with self.busy:
            try:
                w, c = self.chain.wallet(self.faucet, self.faucet_rec)
                if c.get("balance", 0) < FAUCET_GIFT + w.fee:
                    return False
                self.chain.submit(w.send(addr, FAUCET_GIFT, c["epoch"]), self.faucet_rec, c["epoch"])
                return True
            except OSError:
                return False

    # ---- wallet
    def p_wallet(self, name, kp, msg="") -> str:
        rec = self.store.users[name]
        err = ""
        try:
            with self.busy:
                p = self.chain.ask({"type": "QUERY", "what": "pending", "addr": kp.address.hex()})
                if p["sends"]:
                    w, c = self.chain.wallet(kp, rec)
                    for s in p["sends"]:
                        self.chain.submit(w.receive_hash(bytes.fromhex(s["hash"]), s["amount"], c["epoch"]),
                                          rec, c["epoch"])
                    self.store.save()
                c = self.chain.ask({"type": "QUERY", "what": "cell", "addr": kp.address.hex()})
        except OSError as ex:
            c, p, err = {"balance": 0, "epoch": "?"}, {"sends": []}, f"ต่อ node ไม่ได้ ({ex.__class__.__name__}) ตรวจว่า node เปิดอยู่"
        incoming = sum(s["amount"] for s in p["sends"])
        hist = "".join(
            f"<div class='row'><span><b>{'รับจาก' if h['kind'] == 'in' else 'ส่งให้'} {e(h['other'])}</b><br>"
            f"<span class='muted'>{e(h['t'])}</span></span><span class='{h['kind']}'>"
            f"{'+' if h['kind'] == 'in' else '−'}{fmt(h['amount'])}</span></div>" for h in rec["history"][:10])
        return page("วอลเล็ต", f"""
<div style="display:flex;align-items:center;gap:10px"><h1 style="flex:1">สวัสดี {e(name)}</h1><a class="muted" href="/logout">ออก</a></div>
{f'<div class="ok">{e(msg)}</div>' if msg else ''}{f'<div class="warn">{e(err)}</div>' if err else ''}
<div class="hero"><span class="sub">ยอด CTX</span><span class="big">{fmt(c.get('balance', 0))} <span>CTX</span></span>
<span class="sub">ที่อยู่ {short(kp.address.hex())} · รอบที่ {e(c.get('epoch'))}{f' · กำลังรับ {fmt(incoming)}' if incoming else ''}</span></div>
<div class="grid2"><a class="btn gold" href="/send">ส่ง</a><a class="btn light" href="/receive">รับ</a></div>
<div class="card"><h2>รายการล่าสุด</h2>{hist or '<p class="muted">ยังไม่มีรายการ</p>'}</div>
<a class="btn light" href="/wallet">รีเฟรช</a>""")

    def p_send(self, name, err="") -> str:
        others = sorted(n for n in self.store.users if n != name)
        opts = "".join(f"<option value='{e(n)}'>{e(n)} ({short(self.store.users[n]['address'])})</option>" for n in others)
        return page("ส่ง", f"""
<div style="display:flex;align-items:center;gap:10px"><a class="btn light" style="width:44px;height:44px" href="/wallet" aria-label="ย้อนกลับ">‹</a><h1>ส่ง CTX</h1></div>
{f'<div class="warn">{e(err)}</div>' if err else ''}
<form method="post" action="/send" class="card" style="display:flex;flex-direction:column;gap:12px">
<label>ส่งให้คนในกลุ่ม<select name="member"><option value="">— หรือใส่ที่อยู่ด้านล่าง —</option>{opts}</select></label>
<label>ที่อยู่ผู้รับ (40 ตัว)<input name="to" autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="ไม่ต้องใส่ถ้าเลือกจากรายชื่อ"></label>
<label>จำนวน CTX<input name="amount" inputmode="decimal" required placeholder="เช่น 5"></label>
<label>PIN เพื่อยืนยัน<input name="pin" type="password" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" required></label>
<div class="muted">ค่าธรรมเนียม {fmt(self.net.params.min_fee)} CTX · ยืนยันภายในไม่กี่วินาที</div>
<button class="btn navy">ยืนยันการส่ง</button></form>""")

    def send(self, name, kp, f):
        member = f.get("member", "")
        to = self.store.users[member]["address"] if member in self.store.users else f.get("to", "").strip().lower()
        other = member or short(to) if to else ""
        try:
            to_b = bytes.fromhex(to)
            assert len(to_b) == 20
        except (ValueError, AssertionError):
            return self.ok(self.p_send(name, "ที่อยู่ผู้รับไม่ถูกต้อง"))
        if to_b == kp.address:
            return self.ok(self.p_send(name, "ส่งให้ตัวเองไม่ได้"))
        try:
            amount = int(round(float(f.get("amount", "0").replace(",", "")) * UNIT))
        except ValueError:
            amount = 0
        if amount <= 0:
            return self.ok(self.p_send(name, "จำนวนต้องมากกว่า 0"))
        r = self.store.unlock(name, f.get("pin", ""))
        if isinstance(r, str):
            return self.ok(self.p_send(name, r))
        rec = self.store.users[name]
        try:
            with self.busy:
                w, c = self.chain.wallet(kp, rec)
                if c.get("balance", 0) < amount + w.fee:
                    return self.ok(self.p_send(name, f"ยอดไม่พอ (มี {fmt(c.get('balance', 0))} CTX รวมค่าธรรมเนียม)"))
                self.chain.submit(w.send(to_b, amount, c["epoch"]), rec, c["epoch"])
        except OSError:
            return self.ok(self.p_send(name, "ต่อ node ไม่ได้ ลองใหม่อีกครั้ง"))
        self.store.log(name, "out", amount, other)
        if member:
            self.store.log(member, "in", amount, name)
        q = urllib.parse.urlencode({"msg": f"ส่ง {fmt(amount)} CTX ให้ {other} แล้ว จะยืนยันภายในไม่กี่วินาที"})
        return self.redirect("/wallet?" + q)

    def p_receive(self, name, kp) -> str:
        a = kp.address.hex()
        spaced = " ".join(a[i:i + 4] for i in range(0, len(a), 4))
        return page("รับ", f"""
<div style="display:flex;align-items:center;gap:10px"><a class="btn light" style="width:44px;height:44px" href="/wallet" aria-label="ย้อนกลับ">‹</a><h1>รับ CTX</h1></div>
<div class="hero" style="align-items:center;text-align:center"><span class="sub">คนในกลุ่มส่งให้คุณได้ง่ายที่สุด โดยเลือกชื่อ</span>
<span class="big" style="font-size:28px">{e(name)}</span><span class="sub">ในหน้า "ส่ง" ของเขา</span></div>
<div class="card" style="display:flex;flex-direction:column;gap:10px"><span class="muted">หรือให้ที่อยู่นี้</span>
<span class="addr" id="a">{spaced}</span><input id="raw" value="{a}" readonly style="height:44px;font-size:13px">
<button class="btn gold" type="button" onclick="var r=document.getElementById('raw');r.select();r.setSelectionRange(0,99);try{{document.execCommand('copy');this.textContent='คัดลอกแล้ว ✓'}}catch(x){{}}">คัดลอกที่อยู่</button></div>
<div class="note">เงินที่ส่งมาจะเข้าเองเมื่อคุณเปิดหน้าวอลเล็ต</div>""")


def make_handler(app: App):
    class H(http.server.BaseHTTPRequestHandler):
        server_version = "CTXWallet/1"

        def _go(self, method):
            u = urllib.parse.urlsplit(self.path)
            form = dict(urllib.parse.parse_qsl(u.query))
            if method == "POST":
                n = min(int(self.headers.get("Content-Length") or 0), 10_000)
                form.update(urllib.parse.parse_qsl(self.rfile.read(n).decode("utf-8", "replace")))
            try:
                status, headers, body = app.route(method, u.path, form, self.headers.get("Cookie"))
            except Exception as ex:          # keep the server up for the rest of the group
                status, headers, body = 500, {}, page("ผิดพลาด", f"<div class='warn'>เกิดข้อผิดพลาด: {e(type(ex).__name__)}</div><a href='/'>กลับ</a>")
            data = body.encode()
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self._go("GET")

        def do_POST(self):
            self._go("POST")

        def log_message(self, fmt_, *args):
            pass                                 # never log form data (PINs)
    return H


def lan_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--network", required=True)
    ap.add_argument("--node", help="node to talk to (default: the first in network.json)")
    ap.add_argument("--faucet", help="key file that gives 100 test CTX to each new wallet")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--data", default="data")
    a = ap.parse_args()
    net = Network(a.network)
    os.makedirs(a.data, exist_ok=True)
    store = Store(os.path.join(a.data, f"webwallet-{net.chain_tag()}.json"))
    faucet = load_key(a.faucet)[0] if a.faucet else None
    app = App(net, store, Chain(net, a.node), faucet)
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", a.port), make_handler(app))
    print(f"CTX web wallet (TEST ONLY): on phones in this Wi-Fi open  http://{lan_ip()}:{a.port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
