"""Read durable TUF state in a genuinely new process; serve signed bytes offline."""
import argparse,base64,json,os
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse
from tuf.ngclient import Updater
from tuf.ngclient.fetcher import FetcherInterface
from tuf.api.exceptions import DownloadHTTPError

p=argparse.ArgumentParser();p.add_argument('metadata');p.add_argument('bundle');a=p.parse_args()
bundle=json.loads(Path(a.bundle).read_text(encoding='utf-8'))
class Offline(FetcherInterface):
    def _fetch(self,url):
        name=urlparse(url).path.rsplit('/',1)[-1]
        if name not in bundle['metadata']:
            raise DownloadHTTPError('Offline fixture has no such version',404)
        yield base64.b64decode(bundle['metadata'][name])

client=Updater(a.metadata,'https://example.com/metadata/',fetcher=Offline(),bootstrap=None)
before=client._trusted_set.root.version
client._trusted_set.reference_time=datetime.fromisoformat(bundle['now'])
error=None
try:
    client.refresh()
except Exception as exc:
    error={'class':type(exc).__name__,'message':str(exc)}
timestamp=client._trusted_set.timestamp.version if 'timestamp' in client._trusted_set else None
print(json.dumps({'pid':os.getpid(),'root_before_refresh':before,
                  'root_after_refresh':client._trusted_set.root.version,
                  'disk_root_version':__import__('tuf.api.metadata',fromlist=['Metadata']).Metadata.from_bytes((Path(a.metadata)/'root.json').read_bytes()).signed.version,
                  'timestamp_version':timestamp,'error':error},sort_keys=True))
