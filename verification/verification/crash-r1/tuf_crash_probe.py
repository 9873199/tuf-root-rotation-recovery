"""Terminate the updater process at an actual write boundary, without finally cleanup."""
import base64,json,os,sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse
from tuf.ngclient import Updater
from tuf.ngclient.fetcher import FetcherInterface
from tuf.api.exceptions import DownloadHTTPError

metadata,bundlefile,stage=sys.argv[1:]
bundle=json.loads(Path(bundlefile).read_text())
class Offline(FetcherInterface):
    def _fetch(self,url):
        name=urlparse(url).path.rsplit('/',1)[-1]
        if name not in bundle['metadata']:raise DownloadHTTPError('Withheld offline version',404)
        yield base64.b64decode(bundle['metadata'][name])
client=Updater(metadata,'https://example.com/metadata/',bootstrap=None,fetcher=Offline())
client._trusted_set.reference_time=datetime.fromisoformat(bundle['now'])
def terminate():
    print(json.dumps({'reached_crash_boundary':stage,'pid':os.getpid(),'memory_root':client._trusted_set.root.version}),flush=True)
    os._exit(73)
original_replace=os.replace;original_fsync=os.fsync;original_sync=Updater._sync_directory
def replace(src,dst,*args,**kwargs):
    if stage=='before-pointer-replace' and Path(dst).name=='root.json':terminate()
    result=original_replace(src,dst,*args,**kwargs)
    if stage=='after-history-replace' and Path(dst).name=='2.root.json':terminate()
    if stage=='after-pointer-replace' and Path(dst).name=='root.json':terminate()
    return result
def fsync(fd):
    if stage=='before-file-fsync':terminate()
    return original_fsync(fd)
def sync(self,directory):
    result=original_sync(self,directory)
    if stage=='after-history-directory-sync' and Path(directory)==Path(metadata)/'root_history':terminate()
    return result
os.replace=replace;os.fsync=fsync;Updater._sync_directory=sync
client.refresh()
raise RuntimeError('The requested crash boundary was not reached')
