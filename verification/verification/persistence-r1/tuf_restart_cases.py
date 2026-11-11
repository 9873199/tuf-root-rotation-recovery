"""Additional frozen-version checks: actual child-process restart, no live services."""
import base64,json,os,subprocess,sys
from pathlib import Path
import pytest
import tuf_cases as cases
from tuf.api.exceptions import RepositoryError,DownloadError

def bundle(tmp_path,sim,root_count=None):
    data={f'{i+1}.root.json':base64.b64encode(raw).decode('ascii')
          for i,raw in enumerate(sim.signed_roots[:root_count])}
    for name in ('timestamp.json',f'{sim.snapshot.version}.snapshot.json',f'{sim.targets.version}.targets.json'):
        data[name]=base64.b64encode(b''.join(sim._fetch(cases.URL+name))).decode('ascii')
    path=tmp_path/'offline-bundle.json'
    path.write_text(json.dumps({'now':cases.NOW.isoformat(),'metadata':data}),encoding='utf-8')
    return path

def restart(tmp_path,metadata,sim,root_count=None):
    path=bundle(tmp_path,sim,root_count)
    argv=[sys.executable,'-B',str(Path(__file__).with_name('tuf_restart_probe.py')),str(metadata),str(path)]
    child=subprocess.run(argv,capture_output=True,text=True,timeout=30,env=os.environ.copy())
    (tmp_path/'restart-command.json').write_text(json.dumps({'argv':argv,'exit_code':child.returncode,'stdout':child.stdout,'stderr':child.stderr},indent=2),encoding='utf-8')
    assert child.returncode==0,child.stderr
    observed=json.loads(child.stdout.strip().splitlines()[-1]);assert observed['pid']!=os.getpid()
    print(json.dumps({'new_process_restart':observed},sort_keys=True))
    return observed

def test_clean_new_process_uses_last_verified_root_and_timestamp(tmp_path):
    sim=cases.repository();cases.rotate(sim);cases.rotate(sim)
    metadata=tmp_path/'metadata';metadata.mkdir();client=cases.updater(metadata,sim);client.refresh()
    observed=restart(tmp_path,metadata,sim)
    assert observed['root_before_refresh']==observed['root_after_refresh']==observed['disk_root_version']==3
    assert observed['timestamp_version']==sim.timestamp.version and observed['error'] is None

@pytest.mark.parametrize('missing',['old','new'])
def test_rejected_third_root_is_not_new_process_bootstrap(tmp_path,missing):
    sim=cases.repository();valid=cases.rotate(sim)
    invalid=cases.rotate(sim,old_signature=missing!='old',new_signature=missing!='new')
    metadata=tmp_path/'metadata';metadata.mkdir();client=cases.updater(metadata,sim)
    with pytest.raises(RepositoryError):client.refresh()
    assert (metadata/'root.json').read_bytes()==valid
    assert not any(p.read_bytes()==invalid for p in metadata.rglob('*.json') if p.is_file())
    observed=restart(tmp_path,metadata,sim)
    assert observed['root_before_refresh']==observed['root_after_refresh']==observed['disk_root_version']==2
    assert observed['error'] is not None and observed['timestamp_version'] is None

def test_same_version_different_bytes_cannot_advance_trust(tmp_path):
    sim=cases.repository();cases.rotate(sim,version=1)
    assert sim.signed_roots[0]!=sim.signed_roots[1]
    metadata=tmp_path/'metadata';metadata.mkdir();client=cases.updater(metadata,sim)
    with pytest.raises(RepositoryError):client.refresh()
    assert client._trusted_set.root.version==cases.disk_version(metadata)==1
    assert (metadata/'root.json').read_bytes()==sim.signed_roots[0]

def test_download_failure_after_root2_retains_committed_version(tmp_path,monkeypatch):
    sim=cases.repository();valid=cases.rotate(sim);cases.rotate(sim)
    metadata=tmp_path/'metadata';metadata.mkdir();client=cases.updater(metadata,sim)
    original=sim.download_bytes;calls=[]
    def fail(url,max_length):
        if url.endswith('/3.root.json'):
            calls.append(url);raise DownloadError('Injected offline root3 download failure')
        return original(url,max_length)
    monkeypatch.setattr(sim,'download_bytes',fail)
    with pytest.raises(DownloadError,match='Injected offline root3'):client.refresh()
    assert calls and client._trusted_set.root.version==cases.disk_version(metadata)==2
    assert (metadata/'root.json').read_bytes()==valid
    observed=restart(tmp_path,metadata,sim,root_count=2)
    assert observed['root_before_refresh']==observed['root_after_refresh']==observed['disk_root_version']==2
    assert observed['timestamp_version']==sim.timestamp.version and observed['error'] is None
