"""Test-only ephemeral CA and leaf certificates, removed with temp directory."""
import tempfile
import ssl
import subprocess
import unittest
from pathlib import Path
from .airlock import Airlock
from .airlock_tls import server_context,client_context,open_tls_pair,send_tls,fingerprint
from .test_airlock import local_test_verifier

class TLSAirlockTest(unittest.TestCase):
    def test_mtls_identity_and_bilateral(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d)
            def run(*args):
                subprocess.run(["openssl",*map(str,args)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            ca=d/"ca.pem"; cak=d/"ca.key"
            run("req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Fixture CA",
                "-keyout",cak,"-out",ca,"-addext","basicConstraints=critical,CA:TRUE")
            def leaf(name, is_server=False):
                key,csr,pem,ext=(d/(name+x) for x in (".key",".csr",".pem",".ext"))
                run("req","-newkey","rsa:2048","-nodes","-subj","/CN="+name,
                    "-keyout",key,"-out",csr)
                ext.write_text("basicConstraints=CA:FALSE\nextendedKeyUsage="+
                               ("serverAuth\nsubjectAltName=IP:127.0.0.1\n" if is_server else "clientAuth\n"))
                run("x509","-req","-in",csr,"-CA",ca,"-CAkey",cak,"-CAcreateserial",
                    "-days","1","-out",pem,"-extfile",ext)
                return pem,key
            sv,sk=leaf("fixture-server",True)
            ca_a,ka=leaf("fixture-a")
            ca_b,kb=leaf("fixture-b")
            def fp(p):return fingerprint(ssl.PEM_cert_to_DER_cert(p.read_text()))
            ctx=server_context(sv,sk,ca)
            ac,bc=client_context(ca_a,ka,ca),client_context(ca_b,kb,ca)
            gate=Airlock(["collaboration"],["collaboration"],local_test_verifier)
            a,b=open_tls_pair(gate,ctx,fp(ca_a),fp(ca_b))
            try:
                def call(server,context,payload,hostname="127.0.0.1"):
                    return send_tls("127.0.0.1",server.port,payload,context,server_hostname=hostname)
                with self.assertRaises((EOFError,OSError,ssl.SSLError)):
                    call(a,bc,{"op":"poll"})
                with self.assertRaises((EOFError,OSError,ssl.SSLError)):
                    call(b,ac,{"op":"poll"})
                unauth=ssl.create_default_context(cafile=str(ca))
                with self.assertRaises((EOFError,OSError,ssl.SSLError)):
                    call(a,unauth,{"op":"poll"})
                with self.assertRaises(ssl.SSLError):
                    call(a,ac,{"op":"poll"},"wrong.example.invalid")
                p=call(a,ac,{"op":"propose","topic":"collaboration"})
                t=p["ticket"]
                self.assertEqual("denied",call(a,ac,{"op":"send","ticket":t,"signal":"ready"})["status"])
                self.assertEqual("active",call(b,bc,{"op":"approve","ticket":t})["state"])
                self.assertEqual("admitted",call(a,ac,{"op":"send","ticket":t,"signal":"ready"})["state"])
                self.assertEqual("admitted",call(b,bc,{"op":"send","ticket":t,"signal":"done"})["state"])
                self.assertEqual("ready",call(b,bc,{"op":"read","ticket":t})["events"][0]["signal"])
                self.assertEqual("done",call(a,ac,{"op":"read","ticket":t})["events"][0]["signal"])
                gate._verify=None
                self.assertEqual("denied",call(a,ac,{"op":"send","ticket":t,"signal":"working"})["status"])
                self.assertEqual("closed",call(b,bc,{"op":"revoke","ticket":t})["state"])
                self.assertEqual("denied",call(a,ac,{"op":"read","ticket":t})["status"])
            finally:
                gate.reset();a.stop();b.stop()

if __name__=="__main__":unittest.main()
