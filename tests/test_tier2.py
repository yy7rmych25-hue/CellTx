"""Step 4: paying with a palm + PIN, and the attacks the design doc lists."""
import unittest

from celltx.crypto import H, KeyPair
from celltx.ledger import Ledger, TxError
from celltx.tier2 import (HOLD_SECONDS, HOUR, TIER1_MAX, Palm, Terminal, Tier2Error, Tier2Policy,
                          enroll, make_payment, owner_auth, reenroll, rotate_salt, unlock_key)
from celltx.tx import UNIT
from celltx.wallet import Wallet

PIN = "4821"


class Tier2Test(unittest.TestCase):
    def setUp(self):
        self.ledger = Ledger(7001, {})
        self.policy = Tier2Policy(self.ledger)
        self.shop = Terminal(KeyPair())
        self.bank = Terminal(KeyPair(), level="high")
        self.policy.certify(self.shop)
        self.policy.certify(self.bank)
        self.left, self.right = Palm(), Palm()
        self.guardians = [KeyPair() for _ in range(5)]
        self.acct, self.kp = enroll(self.policy, "yai", self.left.scan(), self.right.scan(), PIN,
                                    [g.pubkey for g in self.guardians])
        self.ledger.mint(self.acct.address, 100_000 * UNIT)
        self.merchant = Wallet()

    def bal(self, addr):
        c = self.ledger.cells.get(addr)
        return c.balance if c else 0

    def pay(self, amount, terminal=None, **kw):
        p = make_payment(self.policy, terminal or self.shop, "yai", self.merchant.address, amount,
                         kw.pop("palm", self.left.scan()), kw.pop("pin", PIN), **kw)
        return self.policy.submit(p), p

    # ---- normal use
    def test_noisy_scans_still_unlock_the_same_key(self):
        for _ in range(30):
            self.assertEqual(unlock_key(self.acct, self.left.scan(), PIN).pubkey, self.kp.pubkey)

    def test_small_payment_is_instant(self):
        status, _ = self.pay(150 * UNIT)
        self.assertEqual(status, "done")
        self.assertEqual(self.ledger.pending_sends and list(self.ledger.pending_sends.values())[0][1], 150 * UNIT)

    def test_no_raw_palm_is_stored(self):
        stored = b"".join(v for v in vars(self.acct).values() if isinstance(v, bytes))
        from celltx.tier2 import _pack
        self.assertNotIn(_pack(self.left.bits)[:16], stored)

    # ---- attacks
    def test_fake_hand_is_refused(self):
        with self.assertRaises(Tier2Error) as e:
            self.pay(100 * UNIT, palm=self.left.scan(live=False))
        self.assertEqual(e.exception.code, "liveness_failed")

    def test_someone_elses_palm_with_the_right_pin(self):
        with self.assertRaises(TxError) as e:
            self.pay(100 * UNIT, palm=Palm().scan())
        self.assertEqual(e.exception.code, "not_owner")

    def test_right_palm_wrong_pin(self):
        with self.assertRaises(TxError):
            self.pay(100 * UNIT, pin="0000")

    def test_uncertified_or_forged_terminal(self):
        with self.assertRaises(Tier2Error) as e:
            self.pay(100 * UNIT, terminal=Terminal(KeyPair()))
        self.assertEqual(e.exception.code, "terminal_not_certified")
        p = make_payment(self.policy, self.shop, "yai", self.merchant.address, 100 * UNIT, self.left.scan(), PIN)
        p.terminal_sig = KeyPair().sign(p.tx.hash)
        with self.assertRaises(Tier2Error) as e:
            self.policy.submit(p)
        self.assertEqual(e.exception.code, "bad_terminal_signature")

    def test_suspended_terminal(self):
        self.policy.suspended.add(self.shop.kp.pubkey)
        with self.assertRaises(Tier2Error):
            self.pay(100 * UNIT)

    # ---- tiered limits
    def test_over_tier1_needs_second_palm_and_is_held(self):
        with self.assertRaises(Tier2Error) as e:
            self.pay(5_000 * UNIT)
        self.assertEqual(e.exception.code, "second_palm_required")
        status, p = self.pay(5_000 * UNIT, second_palm=self.right.scan())
        self.assertEqual(status, "held")
        self.assertEqual(self.bal(self.acct.address), 100_000 * UNIT)
        self.policy.advance(HOLD_SECONDS)
        self.assertEqual(self.bal(self.acct.address), 95_000 * UNIT - 1000)

    def test_owner_can_cancel_during_hold(self):
        _, p = self.pay(5_000 * UNIT, second_palm=self.right.scan())
        self.policy.cancel(p.tx.hash, owner_auth(self.kp, H(b"CANCEL", p.tx.hash)))
        self.policy.advance(HOLD_SECONDS)
        self.assertEqual(self.bal(self.acct.address), 100_000 * UNIT)

    def test_over_tier2_needs_guardian_or_high_terminal(self):
        with self.assertRaises(Tier2Error) as e:
            self.pay(30_000 * UNIT, second_palm=self.right.scan())
        self.assertEqual(e.exception.code, "guardian_or_high_terminal_required")
        status, _ = self.pay(30_000 * UNIT, second_palm=self.right.scan(), guardians=[self.guardians[2]])
        self.assertEqual(status, "held")
        status, _ = self.pay(30_000 * UNIT, terminal=self.bank, second_palm=self.right.scan())
        self.assertEqual(status, "held")

    def test_daily_limit_and_24h_raise(self):
        self.pay(1_500 * UNIT)
        with self.assertRaises(Tier2Error) as e:
            self.pay(1_000 * UNIT)
        self.assertEqual(e.exception.code, "over_daily_limit")
        msg = H(b"LIMIT", b"%d" % (5_000 * UNIT))
        self.assertEqual(self.policy.set_limit("yai", 5_000 * UNIT, owner_auth(self.kp, msg)), "in_24h")
        with self.assertRaises(Tier2Error):
            self.pay(1_000 * UNIT)            # not yet
        self.policy.advance(24 * HOUR)
        self.assertEqual(self.pay(1_000 * UNIT)[0], "done")

    def test_thief_raises_limit_owner_cancels(self):
        thief = KeyPair()
        with self.assertRaises(Tier2Error):
            self.policy.set_limit("yai", 10 ** 15, owner_auth(thief, H(b"LIMIT", b"%d" % 10 ** 15)))
        self.policy.set_limit("yai", 10 ** 15, owner_auth(self.kp, H(b"LIMIT", b"%d" % 10 ** 15)))
        self.policy.cancel_limit("yai", owner_auth(self.kp, H(b"CANCEL-LIMIT")))
        self.policy.advance(24 * HOUR)
        self.assertEqual(self.acct.limit, TIER1_MAX)

    # ---- leak and recovery
    def test_rotate_salt_after_leak(self):
        self.pay(100 * UNIT)
        leaked_helper, leaked_salt = self.acct.helper, self.acct.salt
        new = rotate_salt(self.policy, "yai", self.left.scan(), PIN)
        self.assertNotEqual(new.pubkey, self.kp.pubkey)
        self.assertNotEqual(self.acct.salt, leaked_salt)
        # the old key (what a leak could rebuild) no longer controls the cell
        old_acct = type(self.acct)(**{**vars(self.acct), "helper": leaked_helper, "salt": leaked_salt})
        self.policy.accounts["old"] = old_acct
        with self.assertRaises(TxError) as e:
            self.policy.submit(make_payment(self.policy, self.shop, "old", self.merchant.address,
                                            100 * UNIT, self.left.scan(), PIN))
        self.assertEqual(e.exception.code, "not_owner")
        self.assertEqual(self.pay(100 * UNIT)[0], "done")     # same palm, new salt: works

    def test_recovery_needs_3_of_5_and_24h(self):
        new_palm = Palm()                    # e.g. the left hand was injured; enroll another
        kp, helper, salt = reenroll(new_palm.scan(), "9090")
        from celltx.tx import key_hash
        msg = H(b"RECOVER", self.acct.address, key_hash(kp.pubkey))
        two = [(g.pubkey, g.sign(msg)) for g in self.guardians[:2]]
        with self.assertRaises(Tier2Error):
            self.policy.start_recovery("yai", kp.pubkey, helper, salt, two)
        three = [(g.pubkey, g.sign(msg)) for g in self.guardians[:3]]
        self.policy.start_recovery("yai", kp.pubkey, helper, salt, three)
        with self.assertRaises(Tier2Error) as e:
            self.pay(100 * UNIT)
        self.assertEqual(e.exception.code, "account_in_recovery")
        self.policy.advance(24 * HOUR)
        self.assertEqual(self.pay(100 * UNIT, palm=new_palm.scan(), pin="9090")[0], "done")

    def test_owner_cancels_a_guardian_plot(self):
        kp, helper, salt = reenroll(Palm().scan(), "1111")
        from celltx.tx import key_hash
        msg = H(b"RECOVER", self.acct.address, key_hash(kp.pubkey))
        self.policy.start_recovery("yai", kp.pubkey, helper, salt,
                                   [(g.pubkey, g.sign(msg)) for g in self.guardians[2:]])
        self.policy.cancel_recovery("yai", owner_auth(self.kp, H(b"CANCEL-RECOVERY")))
        self.policy.advance(24 * HOUR)
        self.assertEqual(self.pay(100 * UNIT)[0], "done")


if __name__ == "__main__":
    unittest.main()
