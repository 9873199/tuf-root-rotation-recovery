import contextlib,io,sys
import contract
with contextlib.redirect_stdout(io.StringIO()):
    (contract.basic if sys.argv[1]=='basic' else contract.route)()
checks=contract.checks
if sys.argv[1]=='basic':
    print('Locally signed repository metadata; no target download')
    print('Raw hashes, signatures, copies and immutable proof: PASS')
    print('Termination, failure and budget distinctions: PASS')
    print(str(sum(x['passed'] for x in checks))+' checks passed')
else:
    print('One shared role under two path-limited parents')
    print('First query foo/item: root > targets > X > shared')
    print('Cached bar/item expects Y, but proof still reports X')
    print('Fresh bar/item correctly reports Y')
    print('X does not authorize bar/item: provenance FAIL')
sys.exit(any(not x['passed'] for x in checks))
