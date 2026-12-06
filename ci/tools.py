"""Download the official prebuilt test CLI; never compile it."""
import hashlib
import io
from pathlib import Path
import sys
import tarfile
import urllib.request

URL = 'https://github.com/smallstep/cli/releases/download/v0.31.0/step_linux_amd64.tar.gz'
ARCHIVE_SHA256 = '2bc654b26ca467848edb764620d6f17febea9d7d3629368b76dd20ce40c6ef32'
BINARY_SHA256 = '68d61b52d83d5bfaed0f82635952d521f3a4e98c158704b6b8233ef326fbbae3'
with urllib.request.urlopen(URL, timeout=120) as response:
    archive = response.read()
if hashlib.sha256(archive).hexdigest() != ARCHIVE_SHA256:
    raise SystemExit('CLI archive checksum mismatch')
with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as bundle:
    binary = bundle.extractfile('step_linux_amd64/bin/step').read()
if hashlib.sha256(binary).hexdigest() != BINARY_SHA256:
    raise SystemExit('CLI executable checksum mismatch')
path = Path(sys.argv[1])
with path.open('xb') as destination:
    destination.write(binary)
path.chmod(0o700)
print('Verified official Smallstep CLI 0.31.0')
