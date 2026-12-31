import json
import secrets
import unittest
from .client import send
from .airlock import Airlock, AirlockServer, open_pair, VERSION

def local_test_verifier(record, rules):
    # Exactly the GRF equality subset. Test substitute, not independent production verification.
    return all(r["op"] == "equals" and record.get(r["path"][1:]) == r["value"]
               for r in rules)

class TestAirlock(unittest.TestCase):
    def setUp(self):
        self.a_token, self.b_token = secrets.token_hex(32), secrets.token_hex(32)
        self.allowed = ("collaboration", "schedule")
        self.observed = []
        def verify(record, rules):
            self.observed.append(dict(record))
            return local_test_verifier(record, rules)
        self.broker = Airlock(self.allowed, ("collaboration", "project-status"), verifier=verify)
        self.a,self.b = open_pair(self.broker, self.a_token, self.b_token)
    def tearDown(self):
        self.broker.reset()
        self.a.stop()
        self.b.stop()
    def call(self, side, payload, token=None):
        server = self.a if side=="A" else self.b
        return send("127.0.0.1", server.port, payload,
                    token=token if token is not None else (self.a_token if side=="A" else self.b_token))
    def deny(self, result):
        self.assertEqual(result, {"status":"denied","protocol_version":"1"})
    def test_bilateral(self):
        self.deny(self.call("A",{"op":"propose","topic":"schedule"}))
        t=self.call("A",{"op":"propose","topic":"collaboration"})["ticket"]
        self.deny(self.call("A",{"op":"send","ticket":t,"signal":"ready"}))
        self.deny(self.call("B",{"op":"read","ticket":t}))
        self.assertEqual("pending",self.call("B",{"op":"poll"})["state"])
        self.deny(self.call("B",{"op":"approve","ticket":t},token=self.a_token))
        self.assertEqual("active",self.call("B",{"op":"approve","ticket":t})["state"])
        self.deny(self.call("A",{"op":"send","ticket":t,"signal":"ready","secret":"FIXTURE"}))
        self.deny(self.call("B",{"op":"send","ticket":t,"signal":"unapproved words"}))
        self.assertEqual("admitted",self.call("A",{"op":"send","ticket":t,"signal":"ready"})["state"])
        self.assertEqual("admitted",self.call("B",{"op":"send","ticket":t,"signal":"working"})["state"])
        self.deny(self.call("A",{"op":"send","ticket":t,"signal":"ready"}))
        for side, other, expected in (("A","B","working"),("B","A","ready")):
            records=self.call(side,{"op":"read","ticket":t})["events"]
            self.assertEqual([{"policy":VERSION,"topic":"collaboration","from":other,
                "to":side,"signal":expected,"consent_count":2,"free_text":False}],records)
            self.assertNotIn("FIXTURE",json.dumps(records))
        self.assertEqual(2,len(self.observed))
        self.call("B",{"op":"revoke","ticket":t})
        self.deny(self.call("A",{"op":"read","ticket":t}))
    def test_reverse_and_verifier_failure(self):
        t=self.call("B",{"op":"propose","topic":"collaboration"})["ticket"]
        self.call("A",{"op":"approve","ticket":t})
        for verifier in (None,lambda r,rules:False,lambda r,rules:"PASS"):
            self.broker._verify=verifier
            self.deny(self.call("B",{"op":"send","ticket":t,"signal":"done"}))
        def bad(r,rules):raise RuntimeError("fixture-private")
        self.broker._verify=bad
        self.deny(self.call("A",{"op":"send","ticket":t,"signal":"done"}))
        self.assertEqual([],self.call("A",{"op":"read","ticket":t})["events"])
        self.assertEqual([],self.call("B",{"op":"read","ticket":t})["events"])
    def test_default_denied_and_expiry(self):
        self.deny(Airlock().handle("A",{"op":"propose","topic":"collaboration"}))
        now=[0]
        x=Airlock(("collaboration",),("collaboration",),local_test_verifier,lambda:now[0])
        t=x.handle("B",{"op":"propose","topic":"collaboration"})["ticket"]
        x.handle("A",{"op":"approve","ticket":t})
        now[0]=901
        self.deny(x.handle("A",{"op":"send","ticket":t,"signal":"ready"}))
    def test_transport_scope(self):
        with self.assertRaises(ValueError): AirlockServer(self.broker,"A",self.a_token,"0.0.0.0")
        with self.assertRaises(ValueError): open_pair(self.broker,self.a_token,self.a_token)
        self.deny(self.call("A",{"op":"poll","auth_token":"wrong"}))
        self.deny(self.call("B",{"op":"poll","protocol_version":"bad"}))
        self.deny(self.call("B",{"op":"poll","side":"A"}))
if __name__ == "__main__":
    unittest.main()
