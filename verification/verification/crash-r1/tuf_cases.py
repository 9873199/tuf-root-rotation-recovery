"""Offline, generated-key root-rotation checks against the public Updater API."""
import copy
from datetime import UTC,datetime,timedelta
from pathlib import Path
import pytest
from securesystemslib.signer import CryptoSigner
from tests.repository_simulator import RepositorySimulator
from tuf.ngclient import Updater
from tuf.api.exceptions import RepositoryError
from tuf.api.metadata import Metadata,Root

NOW=datetime(2031,1,10,tzinfo=UTC)
URL='https://example.com/metadata/'

def repository():
    sim=RepositorySimulator();sim.safe_expiry=NOW+timedelta(days=30)
    for md in (sim.md_root,sim.md_timestamp,sim.md_snapshot,sim.md_targets):md.signed.expires=sim.safe_expiry
    sim.signed_roots.clear();sim.publish_root()
    return sim

def rotate(sim,*,old_signature=True,new_signature=True,expired=False,version=None):
    prior=list(sim.signers[Root.type].values());new=CryptoSigner.generate_ed25519()
    sim.root.roles[Root.type].keyids.clear();sim.root.add_key(new.public_key,Root.type)
    sim.root.version=sim.root.version+1 if version is None else version
    sim.root.expires=NOW-timedelta(days=1) if expired else NOW+timedelta(days=30)
    sim.signers[Root.type]={}
    if old_signature:
        for signer in prior:sim.add_signer(Root.type,signer)
    if new_signature:sim.add_signer(Root.type,new)
    sim.publish_root();sim.signers[Root.type]={new.public_key.keyid:new}
    return sim.signed_roots[-1]

def updater(path,sim):
    client=Updater(str(path),URL,fetcher=sim,bootstrap=sim.signed_roots[0])
    client._trusted_set.reference_time=NOW
    return client

def disk_version(path):return Metadata.from_bytes((Path(path)/'root.json').read_bytes()).signed.version

@pytest.mark.parametrize('missing',['old','new'])
def test_invalid_third_root_never_becomes_trusted_or_cached(tmp_path,missing):
    sim=repository();valid=rotate(sim);invalid=rotate(sim,old_signature=missing!='old',new_signature=missing!='new')
    client=updater(tmp_path,sim)
    with pytest.raises(RepositoryError):client.refresh()
    assert client._trusted_set.root.version==2
    assert disk_version(tmp_path)==2
    assert (tmp_path/'root.json').read_bytes()==valid
    assert not any(p.read_bytes()==invalid for p in tmp_path.rglob('*.json') if p.is_file())
    restarted=updater(tmp_path,sim)
    with pytest.raises(RepositoryError):restarted.refresh()
    assert restarted._trusted_set.root.version==2 and disk_version(tmp_path)==2

def test_valid_rotation_and_timestamp_agree_after_restart(tmp_path):
    sim=repository();rotate(sim);rotate(sim)
    client=updater(tmp_path,sim);client.refresh()
    assert client._trusted_set.root.version==3 and disk_version(tmp_path)==3
    assert client._trusted_set.timestamp.version==sim.timestamp.version
    restarted=updater(tmp_path,sim);restarted.refresh()
    assert restarted._trusted_set.root.version==3 and disk_version(tmp_path)==3
    assert restarted._trusted_set.timestamp.version==sim.timestamp.version

def test_expired_intermediate_root_can_only_lead_to_newer_valid_root(tmp_path):
    sim=repository();rotate(sim,expired=True);rotate(sim)
    client=updater(tmp_path,sim);client.refresh()
    assert client._trusted_set.root.version==3 and disk_version(tmp_path)==3
    assert client._trusted_set.timestamp.version==sim.timestamp.version

def test_expired_final_root_does_not_authorize_timestamp(tmp_path):
    sim=repository();rotate(sim,expired=True);client=updater(tmp_path,sim)
    with pytest.raises(RepositoryError):client.refresh()
    assert 'timestamp' not in client._trusted_set

def test_skipped_version_is_not_published(tmp_path):
    sim=repository();rotate(sim,version=3);client=updater(tmp_path,sim)
    with pytest.raises(RepositoryError):client.refresh()
    assert client._trusted_set.root.version==1 and disk_version(tmp_path)==1

def test_failed_root_file_replace_does_not_publish_uncommitted_trust(tmp_path,monkeypatch):
    import os
    sim=repository();rotate(sim);client=updater(tmp_path,sim)
    original=os.replace;calls=[]
    def fail_root_file(source,destination,*args,**kwargs):
        if Path(destination).name=='2.root.json':
            calls.append((str(source),str(destination)))
            raise OSError('Injected root-history replace failure')
        return original(source,destination,*args,**kwargs)
    monkeypatch.setattr(os,'replace',fail_root_file)
    with pytest.raises(OSError,match='Injected root-history replace failure'):client.refresh()
    assert calls,'Fault hook was not reached; adapt to the documented persistence API before assessing'
    assert client._trusted_set.root.version==1,'In-memory trust advanced before durable root publication'
    assert disk_version(tmp_path)==1,'Disk trust pointer advanced after root-file replacement failed'
