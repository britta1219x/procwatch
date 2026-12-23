"""Publish a fixed-list client bundle, never keys/tokens/accounts or the database."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import os
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent/'agent'))
from install_https import FILES
import tls_setup
import web_transport


def build(runtime, source, output):
    value = web_transport.settings(runtime/'private/tls-settings.json')
    tls_setup.verify(value)
    blobs = {name:(source/'agent'/name).read_bytes() for name in FILES}
    blobs['install_https.py'] = (source/'agent/install_https.py').read_bytes()
    blobs['ca.pem'] = web_transport.private_file(Path(value['bundle'])/'ca.pem')
    manifest = {'format':1, 'server':'https://'+value['server_ip']+':'+str(value['https_port']),
                'files':{n:hashlib.sha256(d).hexdigest() for n,d in blobs.items() if n != 'install_https.py'}}
    blobs['client-manifest.json'] = json.dumps(manifest,indent=2).encode()
    fd, temporary = tempfile.mkstemp(prefix='.https-client-',suffix='.tar.gz',dir=str(output));os.close(fd)
    try:
        with tarfile.open(temporary, 'w:gz') as archive:
            for name, data in blobs.items():
                info = tarfile.TarInfo('procwatch-https-client/'+name);info.size=len(data);info.mode=0o644
                archive.addfile(info,io.BytesIO(data))
        digest = hashlib.sha256(Path(temporary).read_bytes()).hexdigest()
        final = output/('procwatch-https-client-'+digest[:16]+'.tar.gz')
        # Hash-derived destination; never overwrite an existing different artifact.
        os.chmod(temporary,0o644)
        try: os.link(temporary, final)
        except FileExistsError:
            if hashlib.sha256(final.read_bytes()).hexdigest() != digest: raise ValueError('已存在的发布包摘要不同')
        return final,digest
    finally: os.unlink(temporary)


if __name__ == '__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--runtime',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    path,digest=build(args.runtime.resolve(),Path(__file__).resolve().parent,args.output.resolve())
    print(str(path));print('SHA256 '+digest)
