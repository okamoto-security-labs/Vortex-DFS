"""Isolated CRM reconciliation contract. No provider credentials, clients or network."""
import hashlib
import hmac
import json
import sqlite3
import unittest

KEY = b"synthetic-only-test-key"
ACCOUNT, NOW = "acct_fixture", 1800000000
SCHEMA = """
CREATE TABLE opportunity (id TEXT PRIMARY KEY, checkout TEXT UNIQUE);
CREATE TABLE events (id TEXT PRIMARY KEY, digest TEXT NOT NULL);
CREATE TABLE payment (checkout TEXT PRIMARY KEY, intent TEXT UNIQUE NOT NULL, opp TEXT NOT NULL);
CREATE TABLE refund (intent TEXT NOT NULL, cents INTEGER NOT NULL);
CREATE VIEW converted AS SELECT o.id FROM opportunity o
  JOIN payment p ON p.opp=o.id AND p.checkout=o.checkout
  WHERE NOT EXISTS(SELECT 1 FROM refund r WHERE r.intent=p.intent);
"""

def sign(raw, time=NOW):
    return hmac.new(KEY, str(time).encode() + b"." + raw, hashlib.sha256).hexdigest()

def ingest(db, raw, time, sig):
    if abs(time-NOW)>300 or len(raw)>4096 or not hmac.compare_digest(sign(raw,time),sig):
        raise ValueError("unverified fixture")
    e=json.loads(raw)
    if e["account"]!=ACCOUNT or e["livemode"] is not False or e["currency"]!="usd" or e["amount"]!=49900:
        raise ValueError("wrong payment profile")
    digest=hashlib.sha256(raw).hexdigest()
    with db:
        past=db.execute("SELECT digest FROM events WHERE id=?",(e["id"],)).fetchone()
        if past:
            if past[0]!=digest:
                raise ValueError("event conflict")
            return "duplicate_event"
        db.execute("INSERT INTO events VALUES (?,?)",(e["id"],digest))
        if e["type"]=="checkout.session.completed" and e["paid"] is True and e["price"]=="price_fixture" and e["checkout"].startswith("cs_test_fixture"):
            target=e["checkout"],e["intent"],e["opp"]
            if not db.execute("SELECT 1 FROM opportunity WHERE id=?",(e["opp"],)).fetchone():
                raise ValueError("unknown opportunity")
            prev=db.execute("SELECT checkout,intent,opp FROM payment WHERE checkout=?",(e["checkout"],)).fetchone()
            if prev:
                if prev!=target:
                    raise ValueError("checkout conflict")
                return "duplicate_purchase"
            db.execute("INSERT INTO payment VALUES(?,?,?)",target)
            return "payment_recorded"
        if e["type"]=="charge.refunded" and type(e["cents"]) is int and 1<=e["cents"]<=49900:
            db.execute("INSERT INTO refund VALUES (?,?)",(e["intent"],e["cents"]))
            return "refund_recorded"
        raise ValueError("unsupported fixture")

class Proof(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(SCHEMA)
        with self.db:
            self.db.executemany("INSERT INTO opportunity VALUES (?,?)",[("oppA",None),("oppB","cs_test_fixture_B")])
    def bind(self):
        with self.db:
            self.db.execute("UPDATE opportunity SET checkout='cs_test_fixture_A' WHERE id='oppA' AND checkout IS NULL")
    def send(self, **updates):
        event=dict(id="evt_fixture1",account=ACCOUNT,livemode=False,currency="usd",amount=49900,
                   type="checkout.session.completed",price="price_fixture",paid=True,checkout="cs_test_fixture_A",
                   intent="pi_fixtureA",opp="oppA")
        event.update(updates)
        raw=json.dumps(event,sort_keys=True).encode()
        return ingest(self.db,raw,NOW,sign(raw))
    def conversions(self):
        return list(self.db.execute("SELECT id FROM converted"))
    def test_only_one_conversion(self):
        self.bind()
        self.assertEqual(self.send(),"payment_recorded")
        self.assertEqual(self.send(),"duplicate_event")
        self.assertEqual(self.send(id="evt_fixture_retry"),"duplicate_purchase")
        self.assertEqual(self.conversions(),[("oppA",)])
    def test_out_of_order(self):
        self.send()
        self.assertEqual(self.conversions(),[])
        self.bind()
        self.assertEqual(self.conversions(),[("oppA",)])
    def test_wrong_checkout(self):
        self.bind()
        self.send(checkout="cs_test_fixture_wrong")
        self.assertEqual(self.conversions(),[])
    def test_refund_before_payment(self):
        self.send(type="charge.refunded",id="evt_fixture_ref",cents=100)
        self.bind()
        self.send()
        self.assertEqual(self.conversions(),[])
    def test_refund_after_payment(self):
        self.bind()
        self.send()
        self.send(type="charge.refunded",id="evt_fixture_ref",cents=100)
        self.assertEqual(self.conversions(),[])
    def test_reject_wrong_profile(self):
        for invalid in (dict(livemode=True),dict(price="other"),dict(account="other"),dict(paid=False),dict(opp="unknown")):
            with self.assertRaises(ValueError): self.send(**invalid)
        self.assertEqual(self.db.execute("SELECT count(*) FROM events").fetchone()[0],0)
    def test_reject_signature(self):
        raw=b"{}"
        for t,s in ((NOW,"x"),(NOW-301,sign(raw,NOW-301))):
            with self.assertRaises(ValueError): ingest(self.db,raw,t,s)
    def test_event_payload_conflict(self):
        self.bind()
        self.send()
        with self.assertRaises(ValueError): self.send(opp="oppB")
        self.assertEqual(self.conversions(),[("oppA",)])

if __name__=="__main__":
    unittest.main(verbosity=2)
