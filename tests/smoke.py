"""Test only disposable CA material. No production CA or Google access is used."""
import argparse
from datetime import timedelta
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import mldsa

BASE = Path(__file__).resolve().parent
OID87 = '2.16.840.1.101.3.4.3.19'
HOST = 'ca.srvs.test.internal'


def run(*arguments, **kwargs):
    result = subprocess.run([str(value) for value in arguments], capture_output=True, timeout=120, **kwargs)
    if result.returncode:
        raise RuntimeError(f'{arguments[0]} failed: {result.stderr.decode(errors="replace")[-2000:]}')
    return result.stdout


def certificate(path):
    value = x509.load_pem_x509_certificate(path.read_bytes())
    assert isinstance(value.public_key(), mldsa.MLDSA87PublicKey), 'Unexpected public key'
    assert value.signature_algorithm_oid.dotted_string == OID87, 'Unexpected signature algorithm'
    return value


def prepare(work, step):
    home = work / 'home'
    for name in ('config', 'certs', 'secrets', 'templates', 'db'):
        (home / name).mkdir(parents=True, mode=0o700)
    ca_pass = home / 'secrets/intermediate.password'
    provisioner_pass = home / 'secrets/provisioner.password'
    ca_pass.write_text('disposable-intermediate-fixture-only')
    provisioner_pass.write_text('disposable-enrollment-fixture-only')
    root = home / 'certs/root_ca.crt'
    intermediate = home / 'certs/intermediate_ca.crt'
    # Root private key stays outside the container's mounted home.
    run(step, 'certificate', 'create', 'Disposable Test Root', root, work / 'root.key',
        '--profile', 'root-ca', '--kty', 'ML-DSA-87', '--no-password', '--insecure', '--not-after', '175200h')
    run(step, 'certificate', 'create', 'Disposable Test Intermediate', intermediate,
        home / 'secrets/intermediate_ca_key', '--profile', 'intermediate-ca', '--kty', 'ML-DSA-87',
        '--ca', root, '--ca-key', work / 'root.key', '--password-file', ca_pass, '--not-after', '43800h')
    root_cert, intermediate_cert = certificate(root), certificate(intermediate)
    root_cert.public_key().verify(root_cert.signature, root_cert.tbs_certificate_bytes)
    root_cert.public_key().verify(intermediate_cert.signature, intermediate_cert.tbs_certificate_bytes)
    run(step, 'crypto', 'jwk', 'create', home / 'secrets/provisioner.pub', home / 'secrets/provisioner.jwe',
        '--kty', 'EC', '--crv', 'P-256', '--password-file', provisioner_pass)
    config = json.loads((BASE / 'data/ca.json').read_text())
    config['authority']['provisioners'] = [{
        'type': 'JWK', 'name': 'bootstrap',
        'key': json.loads((home / 'secrets/provisioner.pub').read_text()),
        'encryptedKey': (home / 'secrets/provisioner.jwe').read_text().strip(),
        'options': {'x509': {'templateFile': '/home/step/templates/leaf.tpl'}}}]
    (home / 'config/ca.json').write_text(json.dumps(config))
    shutil.copyfile(BASE / 'data/leaf.tpl', home / 'templates/leaf.tpl')
    return home, intermediate_cert


def request(probe, home, address, work, path='/health', body=None, identity=None):
    args = [probe, '--address', address, '--root', home / 'certs/root_ca.crt', '--name', HOST, '--path', path]
    if body is not None:
        payload = work / 'request.json'
        payload.write_text(json.dumps(body))
        args += ['--body', payload]
    if identity:
        args += ['--cert', identity[0], '--key', identity[1]]
    return json.loads(run(*args))


def issue(step, probe, home, address, work, name, algorithm='ML-DSA-87', extra=None):
    stem = name.replace('*', 'wildcard') + '-' + algorithm
    csr, key = work / (stem + '.csr'), work / (stem + '.key')
    run(step, 'certificate', 'create', name, csr, key, '--csr', '--kty', algorithm,
        '--san', name, '--no-password', '--insecure')
    token = run(step, 'ca', 'token', name, '--offline', '--ca-config', work / 'no-config.json',
                '--key', home / 'secrets/provisioner.jwe', '--password-file', home / 'secrets/provisioner.password',
                '--provisioner', 'bootstrap', '--ca-url', f'https://{HOST}:{address.rsplit(":", 1)[1]}',
                '--root', home / 'certs/root_ca.crt', '--san', name).decode().strip()
    result = request(probe, home, address, work, '/sign', {'csr': csr.read_text(), 'ott': token, **(extra or {})})
    return result, key


def validate_leaf(pem, issuer, name):
    value = x509.load_pem_x509_certificate(pem.encode())
    assert isinstance(value.public_key(), mldsa.MLDSA87PublicKey)
    assert value.signature_algorithm_oid.dotted_string == OID87
    issuer.public_key().verify(value.signature, value.tbs_certificate_bytes)
    assert value.issuer == issuer.subject
    assert value.not_valid_after_utc - value.not_valid_before_utc == timedelta(hours=24)
    assert not value.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert value.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName) == [name]
    usages = value.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert x509.oid.ExtendedKeyUsageOID.SERVER_AUTH in usages
    assert x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH in usages
    return value


def smoke(image, step, probe):
    name = 'step-ca-mldsa-check-' + secrets.token_hex(5)
    report = {'test_only': True, 'image': image, 'profile': 'ML-DSA-87', 'cloud_credentials_mounted': False}
    with tempfile.TemporaryDirectory(prefix='step-ca-mldsa-') as directory:
        work = Path(directory)
        home, issuer = prepare(work, step)
        image_info = json.loads(run('docker', 'image', 'inspect', image))[0]
        assert image_info['Config']['User'] == '1000:1000'
        report['upstream_revision'] = image_info['Config']['Labels']['io.step-ca-mldsa.upstream-revision']
        report['image_id'] = image_info['Id']
        run('docker', 'run', '--detach', '--name', name, '--read-only',
            '--user', f'{os.getuid()}:{os.getgid()}', '--cap-drop', 'ALL',
            '--security-opt', 'no-new-privileges:true', '--tmpfs', '/tmp:mode=1777,size=64m',
            '--publish', '127.0.0.1::9000', '--mount', f'type=bind,source={home},target=/home/step',
            '--env', 'GOOGLE_APPLICATION_CREDENTIALS=/missing-credentials.json',
            '--env', 'GCE_METADATA_HOST=127.0.0.1:1', image)
        try:
            address = run('docker', 'port', name, '9000/tcp').decode().strip()
            last_error = ''
            for _ in range(30):
                try:
                    health = request(probe, home, address, work)
                    assert health['status'] == 200
                    break
                except (RuntimeError, AssertionError) as error:
                    last_error = str(error)
                    time.sleep(0.2)
            else:
                raise RuntimeError('CA did not become healthy: ' + last_error)
            report['endpoint'] = {key: value for key, value in health.items() if key != 'body'}
            report['issued'] = []
            for subject in ('server.apps.test.internal', 'service.srvs.test.internal', 'client.hosts.test.internal',
                            '*.apps.test.internal', '*.srvs.test.internal', '*.hosts.test.internal'):
                response, key = issue(step, probe, home, address, work, subject)
                assert response['status'] == 201, response['body']
                issued = json.loads(response['body'])['crt']
                original = validate_leaf(issued, issuer, subject)
                report['issued'].append(subject)
                if subject == 'server.apps.test.internal':
                    chain = work / 'renewal-chain.crt'
                    chain.write_text(issued + (home / 'certs/intermediate_ca.crt').read_text())
                    renewed = request(probe, home, address, work, '/renew', {}, (chain, key))
                    assert renewed['status'] == 201, renewed['body']
                    new = validate_leaf(json.loads(renewed['body'])['crt'], issuer, subject)
                    assert original.serial_number != new.serial_number
                    assert original.public_key().public_bytes_raw() == new.public_key().public_bytes_raw()
            rejected = request(probe, home, address, work, '/renew', {})
            assert rejected['status'] >= 400, 'Renewal accepted without a client certificate'
            for algorithm in ('ML-DSA-44', 'ML-DSA-65', 'EC'):
                response, _ = issue(step, probe, home, address, work, 'reject.apps.test.internal', algorithm)
                assert response['status'] >= 400, f'Accepted {algorithm}'
            for subject, extra in (('outside.example', {}), ('long.apps.test.internal', {'notAfter': '25h'})):
                response, _ = issue(step, probe, home, address, work, subject, extra=extra)
                assert response['status'] >= 400, f'Accepted forbidden request: {subject}'
            report.update(renewal='passed (immediate mTLS renewal)', weaker_key_rejection='passed',
                          namespace_and_lifetime_rejection='passed', startup_without_google='passed')
            print(json.dumps(report, indent=2))
        except Exception:
            print(run('docker', 'logs', name).decode(errors='replace')[-3000:])
            raise
        finally:
            run('docker', 'rm', '--force', name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', required=True)
    parser.add_argument('--step', type=Path, required=True)
    parser.add_argument('--probe', type=Path, required=True)
    args = parser.parse_args()
    smoke(args.image, args.step.resolve(), args.probe.resolve())
