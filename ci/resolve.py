"""Resolve the requested public upstream ref to an immutable commit."""
import json
import os
import re
import urllib.parse
import urllib.request

ref = os.environ.get('UPSTREAM_REF', 'master')
url = 'https://api.github.com/repos/smallstep/certificates/commits/' + urllib.parse.quote(ref, safe='')
headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'step-ca-mldsa-builder'}
if os.environ.get('GH_TOKEN'):
    headers['Authorization'] = 'Bearer ' + os.environ['GH_TOKEN']
with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as response:
    commit = json.load(response)
sha = commit['sha']
if not re.fullmatch(r'[0-9a-f]{40}', sha):
    raise SystemExit('Upstream did not return a valid commit ID')
print(f'Upstream {ref}: {sha}')
with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
    output.write(f'sha={sha}\n')
