# Tilecast Managed release repository

This repository publishes signed release metadata to GitHub Pages.
It uses [TUF-on-CI](https://github.com/theupdateframework/tuf-on-ci) for
signing events, publication, expiry renewal and client tests. Tilecast uses
regular Ed25519 TUF signatures. No KMS account, hardware purchase, server,
or paid signing service is required.

The release trust contract and setup runbook are in
[gbyo/tilecast: deploy/managed/tuf](https://github.com/gbyo/tilecast/tree/main/deploy/managed/tuf).
Keep `roles.json` here in sync with that policy.

## Key custody

* Root: three distinct encrypted offline keys, any two needed for a root
  change. For a single maintainer, this is key redundancy, not a quorum
  of independent people. Keep the keys and backups apart.
* Targets: two encrypted offline keys, either can sign the delegation.
* Channels and releases: two different encrypted offline release keys,
  shared only between those two delegated roles. Either can sign.
* Snapshot and timestamp: one online Ed25519 key. Only the workflow on
  protected `main` receives the key via its `tuf-online` environment.
  It cannot authorize new release contents. Never put offline keys in CI.

Software keys are extractable if their host or passphrase is compromised.
Use an offline, trusted machine to generate and sign with the offline
keys. Keep independent encrypted backups and do not store keys in a Git
working tree, iCloud Drive, or other synced folder. Use distinct strong
passphrases. Keep at least two root keys recoverable; test your backups.

## Before initialization

1. Use the configured private GitHub App installed only on this repository.
   The repository variable `TUF_ON_CI_APP_ID` and secret
   `TUF_ON_CI_APP_PRIVATE_KEY` are still required.
2. Protect `main` with pull requests, block force pushes, and allow the
   GitHub App to bypass for online metadata commits. Disable PR creation
   and approval by the default Actions token.
3. Create an environment named `tuf-online` in Settings → Environments.
   Permit deployments from **only `main`**. Do not make it require human
   approval for each renewal. Use an environment secret (not a repository
   secret) for the online signing key below.
4. Enable GitHub Pages using Actions. Restrict the `github-pages`
   environment to the `publish` branch. Configure `tuf.tilecast.org` and
   HTTPS for production.
5. Install [uv](https://docs.astral.sh/uv/) on your trusted signing computer.
   Rehearse these instructions with throwaway keys and a throwaway
   repository before signing the production root. Never reuse rehearsal keys.

## Initialize

From a fresh clone, generate one key at a time outside the repository.
Choose an offline storage location appropriate for your computer.
The example names assume local key slots, not separate people.

```sh
uv sync --locked
KEYS="$HOME/tilecast-offline-keys" # choose a nonsynced location
for key in root-1 root-2 root-3 targets-1 targets-2 releases-1 releases-2; do
  uv run --locked python scripts/signing.py keygen "$key" "$KEYS"
done
uv run --locked python scripts/signing.py keygen online "$KEYS"
```

Each offline key is encrypted with its own passphrase. Separate the offline
keys into protected storage after generating them; make separate backups.
The public `*.pub.pem` files may be gathered together for the ceremony.

In the `tuf-online` GitHub environment, create the secret
`TUF_ONLINE_PRIVATE_KEY` with the entire contents of `online.pem`. Never
use a root, targets, or release key here. Delete the local unencrypted
online key after saving it; rotation does not require it.

Create the first signing event:

```sh
git switch -c sign/init
uv run --locked python scripts/signing.py init "$KEYS"
# Review all metadata (including key IDs, delegation and periods).
uv run --locked python scripts/signing.py sign root "$KEYS/root-1.pem"
uv run --locked python scripts/signing.py sign root "$KEYS/root-2.pem"
uv run --locked python scripts/signing.py sign targets "$KEYS/targets-1.pem"
uv run --locked python scripts/signing.py sign channels "$KEYS/releases-1.pem"
uv run --locked python scripts/signing.py sign releases "$KEYS/releases-1.pem"
git add metadata
git commit -m "Initialize Tilecast TUF trust"
git push -u origin sign/init
```

If keys are stored separately, supply their actual paths. Sign only on a
trusted machine after reviewing the content and changes. Merge the signing
event PR only once TUF-on-CI verifies it. The status comment may count
maintainer names rather than keys; verification still requires two distinct
root signatures. The online-sign workflow produces
snapshot and timestamp signatures and publishes the site. Copy only the
public first root into Tilecast after a rehearsal with its actual client.

## Release events and renewal

For each release, add inventory files to `targets/releases/` and the
channel pointers to `targets/channels/` on a `sign/release-X.Y.Z` branch.
Never change a previously published release inventory. Push the branch;
TUF-on-CI updates the delegated metadata. Fetch the resulting upstream
commits before signing. Never execute code from an unreviewed signing
event branch. Review that only the intended metadata and targets change.
Run the local signing tool and Python environment from a separate trusted
checkout, with the event checkout as the working directory (for example,
`/trusted/tilecast-tuf/.venv/bin/python /trusted/tilecast-tuf/scripts/signing.py sign channels /path/to/releases-1.pem`). Review the release assets and compare the proposed
target changes with them. Use the same signing tool to sign `channels` and
`releases` with either release key (only sign the roles that change).
Commit and push the signed metadata; merge the verified event.

TUF-on-CI also opens offline renewal events. Review those changes and sign
the affected roles with the appropriate keys. Renew root with two keys,
targets with one, and both delegated roles with one release key. Never
merge an unverified event. Scheduled runs renew the timestamp with five
days remaining and snapshot with seven days remaining.

## Key rotation and recovery

Start a new signing event branch from current `main` with a clean working
tree. Generate a fresh
key into a different outside directory; use its public key path, not the
private key, to prepare a replacement:

```sh
uv run --locked python scripts/signing.py rotate ROLE OLD_KEY_ID /path/to/replacement.pub.pem
```

* `root`: sign the changed root with a threshold from both the old and
  new root. A retained key counts towards both.
* `targets`: sign root with two root keys and targets with an authorized
  targets key.
* `releases`: sign targets with one targets key, and channels and releases
  with an authorized release key. This rotates the shared key in both roles.
* `online`: sign root with two root keys. The command changes both snapshot
  and timestamp. Replace the environment secret with the fresh online PEM
  just before merging the verified signing event, then dispatch online
  signing on main. The short mismatch window can suspend renewal but
  cannot authorize a release. Do not overwrite the previous signed root.

If rotation stops during a write, do not sign or publish the partial event.
The previous signed metadata remains in the parent commit. Start another
clean signing-event branch from that commit and retry with the same public
replacement key. Keep the failed branch for diagnosis.

If a workflow fails, review the failure issue and manually dispatch online
signing on `main` once corrected. If Pages publishing fails after signing,
dispatch online signing again to publish the current metadata. Installations
keep running their current release and fail closed on expired metadata.
The independent Tilecast monitor checks the published metadata with the
Supervisor client. If fewer than two root keys remain recoverable, a new
trust anchor must be distributed in a new Supervisor package.

## Development checks

`uv run --locked python -m unittest discover -s tests -v` exercises the
local signing tools with disposable keys. The CI test also runs the same
tests with pinned upstream TUF-on-CI installed, including publication,
delegated targets, online rotation and client verification. These tests
do not use production credentials.
