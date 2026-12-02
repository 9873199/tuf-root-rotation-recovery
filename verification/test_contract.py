import hashlib
from dataclasses import FrozenInstanceError
import pytest
from tests.repository_simulator import RepositorySimulator
from tuf.api.metadata import DelegatedRole, Targets
from tuf.api import exceptions
from tuf.ngclient import Updater
from tuf.ngclient.config import UpdaterConfig
from tuf.ngclient.proof import QueryStatus
from securesystemslib.signer import CryptoSigner


def add(sim, parent, name, paths=None, terminating=False):
    sim.add_delegation(parent, DelegatedRole(name, [], 1, terminating, paths or ['*']), Targets(expires=sim.safe_expiry))


def updater(sim, tmp_path, limit=32):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path/'root.json').write_bytes(sim.signed_roots[0])
    return Updater(str(tmp_path), 'https://example.invalid/metadata/', fetcher=sim, config=UpdaterConfig(max_delegations=limit))


def scenario(tmp_path):
    sim=RepositorySimulator();add(sim,'targets','leaf');sim.add_target('leaf',b'harmless','file.txt');sim.update_snapshot()
    return sim,updater(sim,tmp_path)


def names(result):
    return [p.role for p in result.proof.chain]


def test_real_signature_chain_and_original_bytes(tmp_path):
    sim,u=scenario(tmp_path);r=u.get_targetinfo_with_proof('file.txt')
    assert r.status is QueryStatus.FOUND
    assert names(r)==['targets','leaf']
    assert r.proof.target_length==8
    assert r.proof.target_hashes['sha256']==hashlib.sha256(b'harmless').hexdigest()
    for p in r.proof.chain:
        assert p.metadata_sha256==hashlib.sha256((tmp_path/(p.role+'.json')).read_bytes()).hexdigest()
        assert p.version>0
        assert len(p.verified_keyids)>=p.threshold
    assert set(r.proof.chain[-1].verified_keyids)==set(sim.signers['leaf'])
    assert r.target==u.get_targetinfo('file.txt')
    assert not sim.fetch_tracker.targets


def test_result_cannot_mutate_future_authorization(tmp_path):
    sim,u=scenario(tmp_path);r=u.get_targetinfo_with_proof('file.txt');r.target.length=0;r.target.hashes['sha256']='bad'
    assert u.get_targetinfo_with_proof('file.txt').target.length==8
    assert u.get_targetinfo('file.txt').hashes['sha256']==hashlib.sha256(b'harmless').hexdigest()
    with pytest.raises((FrozenInstanceError,AttributeError,TypeError)):r.proof.chain=()
    with pytest.raises(TypeError):r.proof.target_hashes['sha256']='bad'
    exported=r.to_dict();exported['proof']['target_hashes']['sha256']='bad'
    assert r.proof.target_hashes['sha256']!='bad'


def test_cache_reuses_bytes_without_download(tmp_path):
    sim,u=scenario(tmp_path);first=u.get_targetinfo_with_proof('file.txt');before=len(sim.fetch_tracker.metadata);second=u.get_targetinfo_with_proof('file.txt')
    assert len(sim.fetch_tracker.metadata)==before
    assert first.proof==second.proof
    assert not sim.fetch_tracker.targets


def test_complete_absence_has_no_partial_proof(tmp_path):
    sim,u=scenario(tmp_path);r=u.get_targetinfo_with_proof('absent')
    assert r.status is QueryStatus.NOT_FOUND and r.target is None and r.proof is None


def test_budget_exhaustion_is_not_absence(tmp_path):
    sim=RepositorySimulator();add(sim,'targets','a');add(sim,'a','b');sim.add_target('b',b'x','file');sim.update_snapshot();u=updater(sim,tmp_path,1)
    r=u.get_targetinfo_with_proof('file')
    assert r.status is QueryStatus.BUDGET_EXHAUSTED and r.target is None and r.proof is None
    assert r.remaining_roles


def test_terminating_delegation_prevents_later_match(tmp_path):
    sim=RepositorySimulator();add(sim,'targets','stop',terminating=True);add(sim,'targets','later');sim.add_target('later',b'x','file');sim.update_snapshot();u=updater(sim,tmp_path)
    r=u.get_targetinfo_with_proof('file')
    assert r.status is QueryStatus.NOT_FOUND and r.proof is None
    assert 'later' not in [x[0] for x in sim.fetch_tracker.metadata]


def test_warm_diamond_must_report_current_authorizing_parent(tmp_path):
    sim=RepositorySimulator();add(sim,'targets','X',['foo/*']);add(sim,'targets','Y',['bar/*']);add(sim,'X','shared',['foo/*','bar/*']);add(sim,'Y','shared',['foo/*','bar/*']);sim.add_target('shared',b'a','foo/item');sim.add_target('shared',b'b','bar/item');sim.update_snapshot()
    u=updater(sim,tmp_path/'warm');assert names(u.get_targetinfo_with_proof('foo/item'))==['targets','X','shared']
    warm=u.get_targetinfo_with_proof('bar/item');cold=updater(sim,tmp_path/'cold').get_targetinfo_with_proof('bar/item')
    assert names(warm)==['targets','Y','shared']
    assert names(warm)==names(cold)
    assert warm.proof.chain[-1].delegator=='Y'


def test_invalid_signature_is_distinct_and_does_not_cache_partial_proof(tmp_path):
    sim=RepositorySimulator();add(sim,'targets','leaf');sim.add_target('leaf',b'x','file');valid=dict(sim.signers['leaf']);bad=CryptoSigner.generate_ed25519();sim.signers['leaf']={bad.public_key.keyid:bad};sim.update_snapshot();u=updater(sim,tmp_path)
    bad_result=u.get_targetinfo_with_proof('file')
    assert bad_result.status is QueryStatus.INVALID_SIGNATURE and bad_result.proof is None and not bad_result.complete
    sim.signers['leaf']=valid;sim.update_snapshot()
    fresh=updater(sim,tmp_path/'fresh');r=fresh.get_targetinfo_with_proof('file')
    assert r.status is QueryStatus.FOUND
    assert set(r.proof.chain[-1].verified_keyids)==set(valid)


def test_succinct_hash_bucket_proof(tmp_path):
    sim=RepositorySimulator();sim.add_succinct_roles('targets',2,'bins');roles=sim.targets.delegations.succinct_roles;role=roles.get_role_for_target('asset.bin');sim.add_target(role,b'target','asset.bin');sim.update_snapshot();u=updater(sim,tmp_path);r=u.get_targetinfo_with_proof('asset.bin')
    assert r.status is QueryStatus.FOUND and names(r)==['targets',role]
    assert r.proof.chain[-1].delegator=='targets'


def test_cycle_search_terminates_without_fabricated_success(tmp_path):
    sim=RepositorySimulator();add(sim,'targets','a');add(sim,'a','b');add(sim,'b','a');sim.update_snapshot();u=updater(sim,tmp_path,8)
    r=u.get_targetinfo_with_proof('absent')
    assert r.status is QueryStatus.NOT_FOUND and r.target is None and r.proof is None
