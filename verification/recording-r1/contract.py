import argparse,hashlib,json,pathlib,sys,tempfile
from dataclasses import FrozenInstanceError
HERE=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'replay-source'))
from tests.repository_simulator import RepositorySimulator
from tuf.api.metadata import DelegatedRole,Targets
from tuf.ngclient import Updater
from tuf.ngclient.config import UpdaterConfig
from tuf.api.exceptions import MaxDelegationsExceededError,UnsignedMetadataError
from securesystemslib.signer import CryptoSigner
checks=[]
def check(name,actual,expected=True):
 checks.append(dict(name=name,actual=actual,expected=expected,passed=actual==expected))
 print(('PASS' if actual==expected else 'FAIL')+' '+name+': '+str(actual),flush=True)
def add(sim,parent,name,paths=None,terminating=False):
 sim.add_delegation(parent,DelegatedRole(name,[],1,terminating,paths or ['*']),Targets(expires=sim.safe_expiry))
def updater(sim,config=None):
 root=pathlib.Path(tempfile.mkdtemp(prefix='metadata-',dir=HERE))
 (root/'root.json').write_bytes(sim.signed_roots[0])
 return Updater(str(root),'https://example.invalid/metadata/',fetcher=sim,config=config),root
def chain(proof):return [r.role_name for r in proof.chain]
def basic():
 sim=RepositorySimulator();add(sim,'targets','leaf');sim.add_target('leaf',b'harmless','file.txt');sim.update_snapshot()
 u,root=updater(sim);info,proof=u.get_targetinfo_with_proof('file.txt')
 check('basic chain',chain(proof),['root','targets','leaf'])
 check('target digest',proof.hashes['sha256'],hashlib.sha256(b'harmless').hexdigest())
 check('target length',proof.length,8)
 check('legacy agrees',info==u.get_targetinfo('file.txt'))
 check('original metadata digests',all(a.sha256==hashlib.sha256((root/(a.role_name+'.json')).read_bytes()).hexdigest() for a in proof.chain))
 check('verified keyids only',set(proof.chain[-1].keyids),set(sim.signers['leaf']))
 info.length=0;info.hashes['sha256']='bad'
 check('returned target copy cannot pollute',u.get_targetinfo_with_proof('file.txt')[0].length,8)
 try:proof.hashes['sha256']='bad'
 except TypeError:check('proof hashes immutable',True)
 else:check('proof hashes immutable',False)
 try:proof.chain=()
 except FrozenInstanceError:check('proof dataclass immutable',True)
 else:check('proof dataclass immutable',False)
 before=len(sim.fetch_tracker.metadata);u.get_targetinfo_with_proof('file.txt')
 check('cache hit needs no fetch',len(sim.fetch_tracker.metadata),before)
 check('complete absent search',u.get_targetinfo_with_proof('absent'),None)
 check('no target download',len(sim.fetch_tracker.targets),0)
 sim=RepositorySimulator();add(sim,'targets','stop',terminating=True);add(sim,'targets','later');sim.add_target('later',b'x','file');sim.update_snapshot();u,_=updater(sim)
 check('terminating role blocks later match',u.get_targetinfo_with_proof('file'),None)
 check('later role not fetched','later' not in [x[0] for x in sim.fetch_tracker.metadata])
 sim=RepositorySimulator();add(sim,'targets','a');add(sim,'a','b');sim.add_target('b',b'x','file');sim.update_snapshot();u,_=updater(sim,UpdaterConfig(max_delegations=1))
 try:u.get_targetinfo_with_proof('file')
 except MaxDelegationsExceededError:check('incomplete budget has distinct error',True)
 else:check('incomplete budget has distinct error',False)
 sim=RepositorySimulator();add(sim,'targets','a');sim.add_target('a',b'x','file');sim.update_snapshot();orig=sim.signers['a'];rogue=CryptoSigner.generate_ed25519();sim.signers['a']={rogue.public_key.keyid:rogue};u,_=updater(sim)
 try:u.get_targetinfo_with_proof('file')
 except UnsignedMetadataError:check('bad signature rejected distinctly',True)
 else:check('bad signature rejected distinctly',False)
 sim.signers['a']=orig;check('valid retry after failed lookup',u.get_targetinfo_with_proof('file')[0].length,1)

def route():
 sim=RepositorySimulator()
 add(sim,'targets','X',['foo/*']);add(sim,'targets','Y',['bar/*'])
 add(sim,'X','shared',['foo/*','bar/*']);add(sim,'Y','shared',['foo/*','bar/*'])
 sim.add_target('shared',b'alpha','foo/item');sim.add_target('shared',b'bravo','bar/item');sim.update_snapshot()
 u,_=updater(sim)
 _,first=u.get_targetinfo_with_proof('foo/item')
 check('first query route',chain(first),['root','targets','X','shared'])
 _,second=u.get_targetinfo_with_proof('bar/item')
 check('cached second query uses actual route',chain(second),['root','targets','Y','shared'])
 matched=list(sim.targets.delegations.get_roles_for_target('bar/item'))
 check('reported parent authorizes queried path',second.chain[2].role_name in [x[0] for x in matched])
 fresh,_=updater(sim);_,cold=fresh.get_targetinfo_with_proof('bar/item')
 check('fresh second query route',chain(cold),['root','targets','Y','shared'])
 check('cold and warm proof route match',chain(second),chain(cold))
 check('no target download',len(sim.fetch_tracker.targets),0)

if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('mode',choices=['basic','route']);ap.add_argument('--output');a=ap.parse_args()
 (basic if a.mode=='basic' else route)()
 report={'checks':checks,'passed':sum(x['passed'] for x in checks),'failed':sum(not x['passed'] for x in checks)}
 if a.output:pathlib.Path(a.output).write_text(json.dumps(report,indent=2,default=list))
 print('Summary:',report['passed'],'passed,',report['failed'],'failed')
 sys.exit(bool(report['failed']))
