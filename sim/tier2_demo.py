"""Step 4 demo: Grandma pays at the village shop with her palm + PIN, no phone.

Run: python3 sim/tier2_demo.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from celltx.crypto import H, KeyPair  # noqa: E402
from celltx.ledger import Ledger, TxError  # noqa: E402
from celltx.tier2 import (HOLD_SECONDS, HOUR, Palm, Terminal, Tier2Error, Tier2Policy, enroll,  # noqa: E402
                          make_payment, owner_auth, rotate_salt)
from celltx.tx import UNIT  # noqa: E402
from celltx.wallet import Wallet  # noqa: E402


def ctx(v):
    return f"{v / UNIT:,.2f} CTX"


def main():
    ledger = Ledger(7001, {})
    policy = Tier2Policy(ledger)
    shop = Terminal(KeyPair())
    policy.certify(shop)
    left, right = Palm(), Palm()
    guardians = [KeyPair() for _ in range(5)]
    acct, kp = enroll(policy, "yai", left.scan(), right.scan(), "4821", [g.pubkey for g in guardians])
    ledger.mint(acct.address, 50_000 * UNIT)
    shop_wallet = Wallet()
    print("1) ลงทะเบียนฝ่ามือ 2 ข้าง + PIN แล้ว เครือข่ายเก็บแค่ข้อมูลช่วยและเกลือ ไม่มีภาพฝ่ามือ")
    print("   ยอดเริ่มต้น", ctx(ledger.cells[acct.address].balance))

    def attempt(label, **kw):
        palm = kw.pop("palm", left.scan())
        pin = kw.pop("pin", "4821")
        amount = kw.pop("amount", 120 * UNIT)
        try:
            p = make_payment(policy, kw.pop("terminal", shop), "yai", shop_wallet.address, amount, palm, pin, **kw)
            r = policy.submit(p)
            print(f"   {label}: ผ่าน ({r})")
            return p
        except (Tier2Error, TxError) as e:
            print(f"   {label}: ถูกปฏิเสธ ({e.code})")

    print("2) ซื้อของ 120 CTX ด้วยฝ่ามือ + PIN")
    attempt("จ่ายปกติ")
    print("3) การโจมตี")
    attempt("มือปลอม/รูปถ่าย", palm=left.scan(live=False))
    attempt("มือคนอื่น + PIN ถูก", palm=Palm().scan())
    attempt("มือถูก + PIN ผิด", pin="0000")
    attempt("เครื่องสแกนไม่ได้รับรอง", terminal=Terminal(KeyPair()))
    print("4) ซื้อตู้เย็น 15,000 CTX")
    attempt("ฝ่ามือข้างเดียว", amount=15_000 * UNIT)
    p = attempt("ฝ่ามือ 2 ข้าง", amount=15_000 * UNIT, second_palm=right.scan())
    print("   ยอดก่อนพ้นช่วงพัก", ctx(ledger.cells[acct.address].balance))
    policy.advance(HOLD_SECONDS)
    print("   หลังพัก 10 นาที", ctx(ledger.cells[acct.address].balance))
    print("5) ข้อมูลช่วยรั่ว -> เปลี่ยนเกลือ ได้กุญแจใหม่จากฝ่ามือเดิม")
    new = rotate_salt(policy, "yai", left.scan(), "4821")
    print("   กุญแจเก่ายังคุมบัญชีได้ไหม:", ledger.owns(acct.address, kp.pubkey))
    print("   กุญแจใหม่คุมบัญชีได้ไหม:", ledger.owns(acct.address, new.pubkey))
    attempt("จ่ายหลังเปลี่ยนเกลือ")
    print("6) มีคำขอขยายวงเงิน ต้องรอ 24 ชม. และเจ้าของยกเลิกได้ระหว่างนั้น")
    policy.set_limit("yai", 100_000 * UNIT, owner_auth(new, H(b"LIMIT", b"%d" % (100_000 * UNIT))))
    policy.cancel_limit("yai", owner_auth(new, H(b"CANCEL-LIMIT")))
    policy.advance(24 * HOUR)
    print("   วงเงินหลัง 24 ชม.:", ctx(acct.limit))


if __name__ == "__main__":
    main()
