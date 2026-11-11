"""Show the actual platform branch; exit0 means the diagnostic ran, not durability passed."""
import inspect,json,os,sys
from pathlib import Path
from tuf.ngclient import Updater
directory=Path(sys.argv[1]);directory.mkdir(parents=True,exist_ok=True)
method=Updater._sync_directory;events=[]
def trace(frame,event,arg):
    if frame.f_code is method.__code__:
        events.append({'event':event,'line':frame.f_lineno})
        return trace
    return None
sys.settrace(trace)
try:result=method(object(),str(directory))
finally:sys.settrace(None)
report={'os_name':os.name,'method_file':inspect.getsourcefile(method),'source':inspect.getsource(method),'trace_events':events,'return_value':result,'diagnostic_is_not_a_power_loss_test':True}
Path(sys.argv[2]).write_text(json.dumps(report,indent=2),encoding='utf-8')
print('Platform:',os.name)
print('Directory synchronization returned:',result)
print('Executed source lines:',[x['line'] for x in events if x['event']=='line'])
if os.name=='nt':print('The implementation returns before directory synchronization on Windows.')
print('This diagnostic does not establish recovery after a physical power loss.')
