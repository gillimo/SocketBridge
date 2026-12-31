import unittest
from .airlock_preflight import prepare,SCHEMA
class Preflight(unittest.TestCase):
 def base(self):return {'schema':SCHEMA,'local_topics':['collaboration'],'local_owner_consent':True,'peer_topics':[],'peer_owner_consent':False,'peer_platform':None,'transport_verified':False,'independent_verifier_verified':False}
 def test_local_ready_no_peer(self):
  x=prepare(self.base());self.assertEqual(x['state'],'waiting');self.assertNotIn('local-owner-consent',x['remaining']);self.assertIn('peer-owner-opt-in-and-platform',x['remaining']);self.assertFalse(x['release_allowed'])
 def test_deny_extra_field(self):self.assertEqual(prepare(dict(self.base(),secret='fixture'))['state'],'invalid')
 def test_invalid_flags(self):self.assertEqual(prepare(dict(self.base(),peer_owner_consent='yes'))['state'],'invalid')
 def test_disallowed_topic(self):self.assertEqual(prepare(dict(self.base(),peer_topics=['execute']))['state'],'invalid')
 def test_no_overlap(self):
  x=prepare(dict(self.base(),peer_topics=['schedule'],peer_owner_consent=True,peer_platform='ChatGPT'));self.assertIn('shared-topic',x['remaining']);self.assertFalse(x['network_open'])
 def test_positive_still_cannot_grant(self):
  x=prepare(dict(self.base(),peer_topics=['collaboration'],peer_owner_consent=True,peer_platform='ChatGPT',transport_verified=True,independent_verifier_verified=True));self.assertEqual(x['state'],'preflight-complete');self.assertFalse(x['network_open']);self.assertFalse(x['release_allowed'])
if __name__=='__main__':unittest.main()
