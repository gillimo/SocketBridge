"""Non-secret bilateral enrollment preflight, separate from network transport.

No credentials, listeners, peer actions, or production grants. The output is a
readiness record only; the live broker still requires its own independently
verified identities, owner consent, and GRF decision for every release.
"""
import argparse,json
from pathlib import Path
from .airlock import TOPICS

FIELDS={'schema','local_topics','local_owner_consent','peer_topics','peer_owner_consent','peer_platform','transport_verified','independent_verifier_verified'}
SCHEMA='grf-airlock-enrollment/v1'
def prepare(record):
    if type(record) is not dict or set(record)!=FIELDS or record.get('schema')!=SCHEMA:
        return {'state':'invalid','network_open':False,'release_allowed':False}
    for item in ('local_topics','peer_topics'):
        topics=record[item]
        if type(topics) is not list or any(type(t) is not str or t not in TOPICS for t in topics) or len(set(topics))!=len(topics):
            return {'state':'invalid','network_open':False,'release_allowed':False}
    for key in ('local_owner_consent','peer_owner_consent','transport_verified','independent_verifier_verified'):
        if type(record[key]) is not bool:
            return {'state':'invalid','network_open':False,'release_allowed':False}
    if record['peer_platform'] not in (None,'ChatGPT','local-agent','other'):
        return {'state':'invalid','network_open':False,'release_allowed':False}
    overlap=sorted(set(record['local_topics'])&set(record['peer_topics']))
    missing=[]
    if not record['local_owner_consent'] or not record['local_topics']:missing.append('local-owner-consent')
    if not record['peer_owner_consent'] or not record['peer_topics'] or record['peer_platform'] is None:missing.append('peer-owner-opt-in-and-platform')
    if not overlap:missing.append('shared-topic')
    if not record['transport_verified']:missing.append('authenticated-private-transport')
    if not record['independent_verifier_verified']:missing.append('independent-grf-verifier')
    return {'schema':SCHEMA,'state':'waiting' if missing else 'preflight-complete','agreed_topics':overlap,
            'remaining':missing,'network_open':False,'release_allowed':False,
            'note':'This record cannot grant access. The broker independently verifies consent and each release.'}

def cli():
    p=argparse.ArgumentParser(description='Airlock non-secret readiness only')
    p.add_argument('record',type=Path);args=p.parse_args()
    try:
        if args.record.stat().st_size>4096:raise ValueError('oversize')
        record=json.loads(args.record.read_text(encoding='utf-8'))
        result=prepare(record)
    except (OSError,ValueError,TypeError):result={'state':'invalid','network_open':False,'release_allowed':False}
    print(json.dumps(result,indent=2));return 2 if result['state']=='invalid' else 0
if __name__=='__main__':raise SystemExit(cli())
