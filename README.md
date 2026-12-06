# step-ca ML-DSA-87 image

Build and test an unofficial step-ca image from upstream source while official
server releases lack ML-DSA support. Compilation runs in GitHub Actions. The
repository contains source and tests; the deployed executable stays inside the
container image.

Image: `ghcr.io/erickguan/step-ca-mldsa:edge` (Linux amd64).

## Builds

GitHub Actions runs daily at **04:23 UTC**, on pushes to `main`, and through
**Actions → Build and verify image → Run workflow**. Pull requests build and test
without publishing. Manual runs can select an upstream branch, tag or commit;
the default is `smallstep/certificates` `master`.

Each run resolves the ref to a full commit ID, builds with the pinned Go 1.27.4
image, and tests that exact candidate before publishing it. The upstream and
builder revisions are recorded as image labels. No Google or production CA
credentials are used. Failed builds or tests leave `edge` unchanged.

Successful runs publish:

- `edge`: the most recently verified build.
- `sha-<upstream commit prefix>-<run ID>-<attempt>`: a unique tag for that run.

Use the unique tag or image digest for a controlled production update. Use
`edge` if you want the rolling build. CI publishes images; it never connects to
or restarts your server. GitHub can disable schedules in public repositories
after 60 days without repository activity.

The workflow uses the repository's `GITHUB_TOKEN`; no registry secret is needed.
New GHCR packages may initially be private. In the package settings, make it
public for anonymous pulls, or authenticate Docker with `read:packages` access.

## Profile and checks

The image applies a small, tracked patch to upstream:

- Generate the CA's HTTPS endpoint key as ML-DSA-87.
- Give that endpoint an exact 24-hour certificate without backdating.
- Require ML-DSA-87 in the default leaf CSR validator.

The build stops if the patch no longer applies. Upstream dependencies are used
as declared by the selected commit; no dependency upgrade is patched in.

Disposable integration checks verify an all-ML-DSA-87 root/intermediate/leaf
hierarchy, the API endpoint, issuance in three test namespaces, wildcard leaves,
exact 24-hour validity and immediate mTLS renewal. They reject renewal without a
client certificate, weaker ML-DSA and EC leaf keys, unapproved names and 25-hour
requests. The test root key stays outside the container mount.

The official prebuilt `step` CLI and a Go TLS test client run on the CI runner.
The runtime image contains only the server, CA trust bundle and upstream license.
It does not include the CLI, compiler or an initialization script.

This is a signature profile, not a full CNSA 2.0 compliance claim. Enrollment
uses ES256 JWK tokens in the tests. Transport tests use X25519MLKEM768 and may
negotiate AES-128. Windows, Apple and cross-stack interoperability are unverified.

## Run the image

Supply an existing ML-DSA-87 intermediate hierarchy and configuration. The image
does not generate or replace your CA keys. Configure provisioners, namespace
policy, leaf template, 24-hour claims and zero backdating in your own CA config.
The files in `tests/data/` are disposable fixtures, not production configuration.

For an existing whole-folder mount, keep:

| Host path | Container path | Access |
|---|---|---|
| Your step-ca appdata directory | `/home/step` | Read/write |

Set the container repository to a published image tag. Remove previous custom
entrypoint overrides and binary mounts; the image supplies its own executable.
Keep the existing port mapping to container port 9000. The default command is:

```text
/home/step/config/ca.json --password-file /home/step/secrets/intermediate.password
```

The image runs as `1000:1000`. Match data ownership to that UID/GID, or explicitly
set the container user to the owner of your data. Runtime needs no Google
credentials when the intermediate key is local and already signed.

Review the upstream revision, patch and successful checks before applying an
image update to an existing CA. Keep your previous image digest and consistent
CA data available for rollback.

## Sources

- [Upstream step-ca](https://github.com/smallstep/certificates)
- [Upstream unreleased ML-DSA support](https://github.com/smallstep/certificates/blob/master/CHANGELOG.md)
- [Policy patch](patches/mldsa87.patch)
- [Build workflow](.github/workflows/image.yml)

This image is maintained separately from Smallstep's official releases.
