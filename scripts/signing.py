"""Local key ceremony and signing for Tilecast's TUF-on-CI repository.

Use the reference TUF metadata API and securesystemslib for all signatures.
The CI key uses the upstream file2 signer; it is never an offline key.
"""
import argparse
import getpass
import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption, Encoding, NoEncryption, PrivateFormat, PublicFormat,
    load_pem_private_key, load_pem_public_key,
)
from securesystemslib.formats import encode_canonical
from securesystemslib.signer import CryptoSigner, SSlibKey
from tuf.api.metadata import DelegatedRole, Delegations, Metadata, Role, Root, Targets

POLICY = json.loads((Path(__file__).resolve().parents[1] / "roles.json").read_text())
ROLES = POLICY["roles"]
OFFLINE = ("root", "targets", "channels", "releases")
KEY_ROLES = ("root", "targets", "releases")
ONLINE = ("snapshot", "timestamp")
OWNER = "@gbyo"
ONLINE_URI = POLICY["onlineSigning"]["keyUri"]
META = Path("metadata")


def periods(role):
    return {
        "x-tuf-on-ci-expiry-period": ROLES[role]["expiryDays"],
        "x-tuf-on-ci-signing-period": ROLES[role]["signingPeriodDays"],
    }


def expiry(role):
    return datetime.now(UTC) + timedelta(days=ROLES[role]["expiryDays"])


def public_key(path, online=False):
    key = load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Only Ed25519 public keys are supported")
    result = SSlibKey.from_crypto(key)
    if online:
        result.unrecognized_fields["x-tuf-on-ci-online-uri"] = ONLINE_URI
    else:
        result.unrecognized_fields["x-tuf-on-ci-keyowner"] = OWNER
    # TUF-on-CI validates the hash of the full key, including custom fields.
    result.keyid = hashlib.sha256(encode_canonical(result.to_dict()).encode()).hexdigest()
    return result


def new_file(path, data, mode=0o600):
    """Never overwrite an existing key."""
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as f:
        f.write(data)


def keygen(directory, name, password):
    directory = Path(directory).resolve()
    if directory.is_relative_to(Path.cwd().resolve()) or directory.is_relative_to(Path(__file__).resolve().parents[1]):
        raise ValueError("Key directory must be outside the repository")
    if name not in ("online",) + tuple(f"{role}-{i + 1}" for role in KEY_ROLES for i in range(ROLES[role]["signers"])):
        raise ValueError("Unknown key name")
    if name != "online" and not password:
        raise ValueError("Offline keys require a non-empty passphrase")
    if name == "online" and password is not None:
        raise ValueError("The CI key must be in unencrypted PKCS#8 format")
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    private = directory / f"{name}.pem"
    public = directory / f"{name}.pub.pem"
    if private.exists() or public.exists():
        raise FileExistsError("Key or public key already exists")
    key = Ed25519PrivateKey.generate()
    encryption = BestAvailableEncryption(password) if password else NoEncryption()
    new_file(private, key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, encryption))
    new_file(public, key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    return public_key(public, name == "online").keyid


def metadata_path(directory, filename):
    directory = Path(directory)
    path = directory / filename
    if directory.is_symlink() or path.is_symlink():
        raise ValueError("Refusing symlink in metadata path")
    return path


def root_history_path(directory, version):
    history = metadata_path(directory, "root_history")
    return metadata_path(history, f"{version}.root.json")


def save(role, md, directory=META):
    directory = Path(directory)
    path = metadata_path(directory, f"{role}.json")
    history_path = root_history_path(directory, md.signed.version) if role == "root" else None
    directory.mkdir(parents=True, exist_ok=True)
    if history_path:
        history_path.parent.mkdir(exist_ok=True)
    md.to_file(str(path))
    if history_path:
        md.to_file(str(history_path))


def load(role, directory=META):
    return Metadata.from_file(str(metadata_path(directory, f"{role}.json")))


def init(public_dir, directory=META):
    directory = Path(directory)
    if directory.is_symlink() or directory.exists() and any(directory.iterdir()):
        raise ValueError("Metadata already exists; never initialize over an existing repository")
    public_dir = Path(public_dir)
    keys = {
        role: [public_key(public_dir / f"{role}-{i + 1}.pub.pem") for i in range(ROLES[role]["signers"])]
        for role in KEY_ROLES
    }
    online = public_key(public_dir / "online.pub.pem", online=True)
    all_keys = [key for role in KEY_ROLES for key in keys[role]] + [online]
    if len({key.keyval["public"] for key in all_keys}) != len(all_keys):
        raise ValueError("Never reuse a private key across roles or root slots")
    root_keys = {key.keyid: key for role in ("root", "targets") for key in keys[role]}
    root_keys[online.keyid] = online
    roles = {
        role: Role([key.keyid for key in keys[role]], ROLES[role]["threshold"])
        for role in ("root", "targets")
    }
    for role in ONLINE:
        roles[role] = Role([online.keyid], 1, periods(role))
    root = Root(version=1, expires=expiry("root"), keys=root_keys,
                roles=roles, consistent_snapshot=True, unrecognized_fields=periods("root"))
    delegated_roles = {
        role: DelegatedRole(role, [key.keyid for key in keys["releases"]],
                            ROLES[role]["threshold"], terminating=True,
                            paths=ROLES[role]["paths"])
        for role in ("channels", "releases")
    }
    targets = Targets(version=1, expires=expiry("targets"),
                      delegations=Delegations({key.keyid: key for key in keys["releases"]},
                                              delegated_roles),
                      unrecognized_fields=periods("targets"))
    save("root", Metadata(root), directory)
    save("targets", Metadata(targets), directory)
    for role in ("channels", "releases"):
        save(role, Metadata(Targets(version=1, expires=expiry(role),
                                    unrecognized_fields=periods(role))), directory)


def authorized_keys(role, directory):
    delegator = load("targets" if role in ("channels", "releases") else "root", directory).signed
    delegation = delegator.get_delegated_role(role)
    result = {keyid: delegator.get_key(keyid) for keyid in delegation.keyids}
    if role == "root" and delegator.version > 1:
        # Root rotation needs old AND new threshold signatures.
        previous = Metadata.from_file(str(root_history_path(directory, delegator.version - 1))).signed
        for keyid in previous.roles["root"].keyids:
            result[keyid] = previous.keys[keyid]
    return result


def sign(role, private_path, password, directory=META, targets_dir=Path("targets")):
    if role not in OFFLINE:
        raise ValueError("Only offline roles can be signed locally with this command")
    if not password:
        raise ValueError("Offline keys must be encrypted")
    private_path = Path(private_path).resolve()
    if private_path.is_relative_to(Path(directory).resolve().parent):
        raise ValueError("Offline private key must be outside the repository")
    try:
        private = load_pem_private_key(private_path.read_bytes(), password)
    except (TypeError, ValueError) as error:
        raise ValueError("Could not unlock an encrypted offline key") from error
    if not isinstance(private, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key")
    public = SSlibKey.from_crypto(private.public_key())
    md = load(role, directory)
    expected_type = Root if role == "root" else Targets
    if not isinstance(md.signed, expected_type):
        raise ValueError("Unexpected metadata type")
    if md.signed.is_expired():
        raise ValueError("Metadata is expired; start a renewal signing event")
    if isinstance(md.signed, Targets):
        # Sign only metadata that actually describes the checked-out files.
        if Path(targets_dir).is_symlink():
            raise ValueError("Refusing symlink in targets directory")
        target_root = Path(targets_dir).resolve()
        for name, target in md.signed.targets.items():
            path = (target_root / name).resolve()
            if not path.is_relative_to(target_root):
                raise ValueError("Target path escapes the targets directory")
            with path.open("rb") as f:
                target.verify_length_and_hashes(f)
    matched = []
    for key in authorized_keys(role, directory).values():
        if key.keyval == public.keyval and "x-tuf-on-ci-keyowner" in key.unrecognized_fields and "x-tuf-on-ci-online-uri" not in key.unrecognized_fields:
            signature = md.sign(CryptoSigner(private, key), append=True)
            key.verify_signature(signature, md.signed_bytes)
            matched.append(key.keyid)
    if not matched:
        raise ValueError("Private key is not authorized for this role")
    save(role, md, directory)
    return matched


def rotate(role, old_keyid, replacement, directory=META):
    """Prepare a signing event for one replacement (do not sign or publish)."""
    root_md = load("root", directory)
    root = root_md.signed
    targets_md = load("targets", directory)
    targets = targets_md.signed
    root.verify_delegate("root", root_md.signed_bytes, root_md.signatures)
    root.verify_delegate("targets", targets_md.signed_bytes, targets_md.signatures)
    online = role == "online"
    replacement_key = public_key(replacement, online)
    if any(k.keyval == replacement_key.keyval for k in list(root.keys.values()) + list(targets.delegations.keys.values())):
        raise ValueError("Replacement must be a fresh key")
    md = targets_md if role == "releases" else root_md
    delegator = md.signed
    delegated_roles = ONLINE if online else (("channels", "releases") if role == "releases" else (role,))
    if any(old_keyid not in delegator.get_delegated_role(r).keyids for r in delegated_roles):
        raise ValueError("Old key is not in the role")
    # Validate every affected file against the old delegation before changing
    # any metadata. An incomplete or unsigned signing event must not be rotated.
    changed_delegates = ("channels", "releases") if role == "releases" else (("targets",) if role == "targets" else ())
    delegates = {}
    for delegated_role in changed_delegates:
        delegated = load(delegated_role, directory)
        if not isinstance(delegated.signed, Targets):
            raise ValueError(f"Unexpected metadata type for {delegated_role}")
        delegator.verify_delegate(delegated_role, delegated.signed_bytes, delegated.signatures)
        delegates[delegated_role] = delegated
    # Keep the previous root, including its threshold signatures.
    for r in delegated_roles:
        delegator.add_key(replacement_key, r)
        delegator.revoke_key(old_keyid, r)
    changed_role = "targets" if role == "releases" else "root"
    md.signed.version += 1
    md.signed.expires = expiry(changed_role)
    md.signatures.clear()
    for delegated_role, delegated in delegates.items():
        delegated.signed.version += 1
        delegated.signed.expires = expiry(delegated_role)
        delegated.signatures.clear()
    save(changed_role, md, directory)
    for delegated_role, delegated in delegates.items():
        save(delegated_role, delegated, directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("keygen", help="Generate one key outside this repository")
    gen.add_argument("name")
    gen.add_argument("directory", type=Path)
    bootstrap = commands.add_parser("init", help="Create unsigned first metadata from public keys")
    bootstrap.add_argument("public_dir", type=Path)
    signing = commands.add_parser("sign", help="Sign reviewed metadata with one encrypted offline key")
    signing.add_argument("role", choices=OFFLINE)
    signing.add_argument("private_key", type=Path)
    rotation = commands.add_parser("rotate", help="Replace one key; requires a signing event and signatures")
    rotation.add_argument("role", choices=KEY_ROLES + ("online",))
    rotation.add_argument("old_keyid")
    rotation.add_argument("replacement_public_key", type=Path)
    args = parser.parse_args()
    if args.command == "keygen":
        password = None
        if args.name != "online":
            password = getpass.getpass("Passphrase for this offline key: ").encode()
            if getpass.getpass("Confirm passphrase: ").encode() != password:
                parser.error("Passphrases differ")
        print("Public key ID:", keygen(args.directory, args.name, password))
    elif args.command == "init":
        init(args.public_dir)
        print("Created unsigned metadata. Review all public keys and sign offline.")
    elif args.command == "sign":
        md = load(args.role)
        print(f"Signing {args.role} v{md.signed.version}, expires {md.signed.expires}")
        if input("Have you reviewed the metadata and targets? Type yes: ") != "yes":
            parser.error("Signing cancelled")
        print("Signed key IDs:", ", ".join(sign(args.role, args.private_key, getpass.getpass("Key passphrase: ").encode())))
    else:
        rotate(args.role, args.old_keyid, args.replacement_public_key)
        print("Replacement prepared; review and sign the changed offline role(s).")


if __name__ == "__main__":
    main()
