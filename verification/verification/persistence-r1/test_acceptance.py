"""Fault injection at the frozen persistence API, followed by a real new process."""
import json,os
from pathlib import Path
import pytest
from tuf.ngclient import Updater
import tuf_cases as cases
import tuf_restart_cases as restarts

MARK='Injected independent persistence failure'

@pytest.mark.parametrize('stage',['partial-write','file-fsync','history-replace','history-directory-sync','pointer-replace','pointer-directory-sync'])
def test_persistence_fault_has_deterministic_disk_memory_and_new_process(stage,tmp_path,monkeypatch):
    sim=cases.repository();root1=sim.signed_roots[0];root2=cases.rotate(sim)
    metadata=tmp_path/'metadata';metadata.mkdir();client=cases.updater(metadata,sim)
    calls=[]
    original_fdopen=os.fdopen;original_fsync=os.fsync;original_replace=os.replace;original_sync=Updater._sync_directory
    class PartialWriter:
        def __init__(self,inner):self.inner=inner
        def __enter__(self):self.inner.__enter__();return self
        def __exit__(self,*args):return self.inner.__exit__(*args)
        def __getattr__(self,name):return getattr(self.inner,name)
        def write(self,data):
            if data==root2:
                self.inner.write(data[:len(data)//3]);self.inner.flush();calls.append('partial-write');raise OSError(MARK)
            return self.inner.write(data)
    def fdopen(fd,*args,**kwargs):return PartialWriter(original_fdopen(fd,*args,**kwargs))
    def fsync(fd):
        if not calls:calls.append('file-fsync');raise OSError(MARK)
        return original_fsync(fd)
    def replace(src,dst,*args,**kwargs):
        desired='2.root.json' if stage=='history-replace' else 'root.json'
        if Path(dst).name==desired:
            calls.append(stage);raise OSError(MARK)
        return original_replace(src,dst,*args,**kwargs)
    def sync(self,directory):
        desired=metadata/'root_history' if stage=='history-directory-sync' else metadata
        if Path(directory)==desired:
            calls.append(stage);raise OSError(MARK)
        return original_sync(self,directory)
    with monkeypatch.context() as patch:
        if stage=='partial-write':patch.setattr(os,'fdopen',fdopen)
        elif stage=='file-fsync':patch.setattr(os,'fsync',fsync)
        elif stage.endswith('replace'):patch.setattr(os,'replace',replace)
        else:patch.setattr(Updater,'_sync_directory',sync)
        with pytest.raises(OSError,match=MARK):client.refresh()
    assert calls,'Fault hook was never reached'
    published=stage in ('history-directory-sync','pointer-replace','pointer-directory-sync')
    expected=2 if published else 1
    memory=2 if stage in ('pointer-replace','pointer-directory-sync') else 1
    assert client._trusted_set.root.version==memory
    rootfile=metadata/'root_history/2.root.json'
    assert rootfile.exists()==published
    if published:assert rootfile.read_bytes()==root2
    assert not any(path.name.startswith('tmp') for path in metadata.rglob('*'))
    # Withhold root2 remotely: a new process can only adopt it from verified disk history.
    observed=restarts.restart(tmp_path,metadata,sim,root_count=1)
    assert observed['root_after_refresh']==observed['disk_root_version']==expected
    assert observed['timestamp_version']==sim.timestamp.version and observed['error'] is None
    print(json.dumps({'fault_stage':stage,'memory_before_restart':memory,'published_history_version':expected,'recovered_version':observed['root_after_refresh']},sort_keys=True))
