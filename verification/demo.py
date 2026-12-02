from pathlib import Path
import tempfile,hashlib
from tests.repository_simulator import RepositorySimulator
from tuf.api.metadata import DelegatedRole,Targets
from tuf.ngclient import Updater,UpdaterConfig
from tuf.ngclient.proof import QueryStatus
from securesystemslib.signer import CryptoSigner

def make(sim,p):
    p.mkdir();(p/"root.json").write_bytes(sim.signed_roots[0])
    return Updater(str(p),"https://example.invalid/metadata/",fetcher=sim,config=UpdaterConfig(max_delegations=8))
sim=RepositorySimulator()
sim.add_delegation("targets",DelegatedRole("release",[],1,False,["*"]),Targets(expires=sim.safe_expiry))
sim.add_target("release",b"approved asset","asset.bin");sim.update_snapshot()
with tempfile.TemporaryDirectory() as td:
    root=Path(td);u=make(sim,root/"valid")
    result=u.get_targetinfo_with_proof("asset.bin")
    assert result.status is QueryStatus.FOUND
    print("Verified target:",result.target.path)
    print("Authorized route:"," -> ".join(result.proof.roles))
    for role in result.proof.chain:
        expected=hashlib.sha256((root/"valid"/(role.role+".json")).read_bytes()).hexdigest()
        assert role.metadata_sha256==expected
        print("Role",role.role,"version",role.version,"verified keys",len(role.verified_keyids))
        print("Original metadata SHA-256:",role.metadata_sha256)
    before=len(sim.fetch_tracker.metadata)
    cached=u.get_targetinfo_with_proof("asset.bin")
    assert cached.proof==result.proof and len(sim.fetch_tracker.metadata)==before
    print("Cached proof: same route and original-byte digest")
    result.target.length=0
    assert u.get_targetinfo_with_proof("asset.bin").target.length==14
    print("Caller mutation: cannot alter later queries")
    rogue=CryptoSigner.generate_ed25519();sim.signers["release"]={rogue.public_key.keyid:rogue};sim.update_snapshot()
    rejected=make(sim,root/"invalid").get_targetinfo_with_proof("asset.bin")
    assert rejected.status is QueryStatus.INVALID_SIGNATURE and rejected.proof is None
    print("Untrusted signature:",rejected.status.value,"; proof =",rejected.proof)
    assert not sim.fetch_tracker.targets
    print("No target payload downloaded. All checks passed.")
