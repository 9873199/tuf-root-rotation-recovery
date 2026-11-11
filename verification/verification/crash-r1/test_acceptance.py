"""Observe durable state after os._exit from a separate updater process."""
import json,os,subprocess,sys
from pathlib import Path
import pytest
import tuf_cases as cases
import tuf_restart_cases as restarts

@pytest.mark.parametrize('stage',['before-file-fsync','after-history-replace','after-history-directory-sync','before-pointer-replace','after-pointer-replace'])
def test_abrupt_exit_recovers_from_disk_without_newer_remote_root(tmp_path,stage):
    sim=cases.repository();root2=cases.rotate(sim)
    metadata=tmp_path/'metadata';metadata.mkdir();cases.updater(metadata,sim)
    bundle=restarts.bundle(tmp_path,sim)
    argv=[sys.executable,'-B',str(Path(__file__).with_name('tuf_crash_probe.py')),str(metadata),str(bundle),stage]
    child=subprocess.run(argv,capture_output=True,text=True,timeout=30,env=os.environ.copy())
    print(json.dumps({'abrupt_exit_command':argv,'exit_code':child.returncode,'stdout':child.stdout,'stderr':child.stderr},sort_keys=True))
    assert child.returncode==73,child.stderr
    marker=json.loads(child.stdout.strip().splitlines()[-1]);assert marker['reached_crash_boundary']==stage and marker['pid']!=os.getpid()
    expected=1 if stage=='before-file-fsync' else 2
    rootfile=metadata/'root_history/2.root.json'
    assert rootfile.exists()==(expected==2)
    if expected==2:assert rootfile.read_bytes()==root2
    observed=restarts.restart(tmp_path,metadata,sim,root_count=1)
    assert observed['root_after_refresh']==observed['disk_root_version']==expected
    assert observed['error'] is None and observed['timestamp_version']==sim.timestamp.version
