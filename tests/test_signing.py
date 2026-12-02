import shutil
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from securesystemslib.exceptions import StorageError
from tuf.api.exceptions import DownloadHTTPError, LengthOrHashMismatchError, UnsignedMetadataError
from tuf.api.serialization import DeserializationError
from tuf.ngclient import FetcherInterface, Updater
from tuf.api.metadata import TargetFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import signing

try:
    from tuf_on_ci._repository import CIRepository
    from tuf_on_ci.signing_event import _find_changed_target_roles
except ImportError:
    CIRepository = None


class StaticFetcher(FetcherInterface):
    def __init__(self, root):
        self.root = root

    def _fetch(self, url):
        path = self.root / urlsplit(url).path.lstrip("/")
        if not path.is_file():
            raise DownloadHTTPError("Not found", 404)
        yield path.read_bytes()


class Signing(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.metadata = self.base / "repo" / "metadata"
        self.targets = self.metadata.parent / "targets"
        self.keys = self.base / "keys"
        self.password = b"disposable test password"
        for role in signing.KEY_ROLES:
            for i in range(signing.ROLES[role]["signers"]):
                signing.keygen(self.keys, f"{role}-{i+1}", self.password)
        signing.keygen(self.keys, "online", None)
        signing.init(self.keys, self.metadata)

    def sign(self, role, key):
        return signing.sign(role, self.keys / f"{key}.pem", self.password,
                            self.metadata, self.targets)

    def verify(self, role):
        md = signing.load(role, self.metadata)
        delegate = signing.load("targets" if role in ("channels", "releases") else "root", self.metadata)
        delegate.signed.verify_delegate(role, md.signed_bytes, md.signatures)

    def sign_all(self):
        self.sign("root", "root-1")
        self.sign("root", "root-2")
        self.sign("targets", "targets-1")
        self.sign("channels", "releases-1")
        self.sign("releases", "releases-1")

    def test_threshold_and_delegation(self):
        self.sign("root", "root-1")
        with self.assertRaises(UnsignedMetadataError):
            self.verify("root")
        self.sign("root", "root-3")
        self.verify("root")
        self.assertEqual(signing.load("root", self.metadata).signed.roles["root"].threshold, 2)
        self.sign("targets", "targets-2")
        self.sign("channels", "releases-2")
        self.sign("releases", "releases-2")
        for role in signing.OFFLINE:
            self.verify(role)
        history = self.metadata / "root_history" / "1.root.json"
        self.assertEqual(history.read_bytes(), (self.metadata / "root.json").read_bytes())

    def test_offline_key_cannot_sign_other_roles(self):
        with self.assertRaisesRegex(ValueError, "not authorized"):
            self.sign("root", "targets-1")
        with self.assertRaises(ValueError):
            self.sign("root", "online")
        with self.assertRaisesRegex(ValueError, "Only offline"):
            self.sign("timestamp", "root-1")

    def test_key_files_are_encrypted_and_never_overwritten(self):
        self.assertIn(b"ENCRYPTED PRIVATE KEY", (self.keys / "root-1.pem").read_bytes())
        self.assertEqual((self.keys / "root-1.pem").stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            signing.keygen(self.keys, "root-1", self.password)
        with self.assertRaises(ValueError):
            signing.keygen(self.keys / "invalid", "targets-1", None)
        with self.assertRaisesRegex(ValueError, "already exists"):
            signing.init(self.keys, self.metadata)

    def test_reused_public_key_is_rejected(self):
        shutil.copyfile(self.keys / "root-1.pub.pem", self.keys / "targets-1.pub.pem")
        with self.assertRaisesRegex(ValueError, "reuse"):
            signing.init(self.keys, self.base / "other-metadata")

    def test_target_tamper_refused(self):
        path = self.targets / "channels" / "stable.json"
        path.parent.mkdir(parents=True)
        path.write_text("expected")
        md = signing.load("channels", self.metadata)
        md.signed.targets["channels/stable.json"] = TargetFile.from_file("channels/stable.json", str(path))
        signing.save("channels", md, self.metadata)
        path.write_text("tampered")
        with self.assertRaises(LengthOrHashMismatchError):
            self.sign("channels", "releases-1")
        path.write_text("expected")
        self.sign("channels", "releases-1")
        self.verify("channels")

    def test_metadata_symlink_refused(self):
        original = self.metadata / "root.json"
        external = self.base / "outside.json"
        original.rename(external)
        original.symlink_to(external)
        before = external.read_bytes()
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.sign("root", "root-1")
        self.assertEqual(before, external.read_bytes())

    def test_root_rotation_requires_old_and_new_threshold(self):
        self.sign_all()
        old = signing.load("root", self.metadata)
        replacement = self.base / "replacement"
        signing.keygen(replacement, "root-1", self.password)
        signing.rotate("root", old.signed.roles["root"].keyids[0],
                       replacement / "root-1.pub.pem", self.metadata)
        self.sign("root", "root-1")  # old key
        self.sign("root", "root-2")  # retained key
        md = signing.load("root", self.metadata)
        old.signed.verify_delegate("root", md.signed_bytes, md.signatures)
        with self.assertRaises(UnsignedMetadataError):
            self.verify("root")
        signing.sign("root", replacement / "root-1.pem", self.password,
                     self.metadata, self.targets)
        self.verify("root")
        md = signing.load("root", self.metadata)
        self.assertEqual(md.signed.version, 2)
        self.assertEqual(old.to_bytes(), (self.metadata / "root_history" / "1.root.json").read_bytes())

    def test_online_rotation_preserves_shared_role_and_offline_threshold(self):
        self.sign_all()
        old = signing.load("root", self.metadata)
        replacement = self.base / "replacement"
        signing.keygen(replacement, "online", None)
        signing.rotate("online", old.signed.roles["timestamp"].keyids[0],
                       replacement / "online.pub.pem", self.metadata)
        self.sign("root", "root-1")
        self.sign("root", "root-2")
        self.verify("root")
        md = signing.load("root", self.metadata)
        self.assertEqual(md.signed.roles["timestamp"].keyids, md.signed.roles["snapshot"].keyids)
        self.assertNotEqual(old.signed.roles["timestamp"].keyids, md.signed.roles["timestamp"].keyids)

    def test_release_key_rotation_updates_both_delegations(self):
        self.sign_all()
        old = signing.load("targets", self.metadata)
        replacement = self.base / "replacement"
        signing.keygen(replacement, "releases-1", self.password)
        signing.rotate("releases", old.signed.delegations.roles["releases"].keyids[0],
                       replacement / "releases-1.pub.pem", self.metadata)
        self.sign("targets", "targets-1")
        with self.assertRaises(UnsignedMetadataError):
            self.verify("channels")
        for role in ("channels", "releases"):
            signing.sign(role, replacement / "releases-1.pem", self.password,
                         self.metadata, self.targets)
            self.verify(role)
        self.verify("targets")

    def test_release_rotation_refuses_incomplete_metadata_without_changes(self):
        self.sign_all()
        old = signing.load("targets", self.metadata)
        replacement = self.base / "replacement"
        signing.keygen(replacement, "releases-1", self.password)
        releases = self.metadata / "releases.json"
        original = releases.read_bytes()
        md = signing.load("releases", self.metadata)
        md.signatures.clear()
        for failure, expected in (("missing", StorageError), ("malformed", DeserializationError),
                                  ("unsigned", UnsignedMetadataError)):
            with self.subTest(failure=failure):
                if failure == "missing":
                    releases.unlink()
                elif failure == "malformed":
                    releases.write_text("invalid metadata")
                else:
                    signing.save("releases", md, self.metadata)
                before = {p: p.read_bytes() for p in self.metadata.rglob("*.json")}
                with self.assertRaises(expected):
                    signing.rotate("releases", old.signed.delegations.roles["releases"].keyids[0],
                                   replacement / "releases-1.pub.pem", self.metadata)
                self.assertEqual(before, {p: p.read_bytes() for p in self.metadata.rglob("*.json")})
                releases.write_bytes(original)

    @unittest.skipUnless(CIRepository is not None, "Run with pinned upstream TUF-on-CI")
    def test_upstream_publication_and_online_rotation(self):
        self.sign_all()
        empty = self.base / "previous"
        empty.mkdir()
        repo = CIRepository(str(self.metadata), str(empty))
        for role in signing.OFFLINE:
            self.assertTrue(repo.status(role)[0].valid, role)
        # The pinned signing-event tool maps the first path segment to a role.
        for path, payload in (("channels/stable.json", '{"version":"1.6.0"}'),
                              ("releases/1.6.0.json", '{"version":"1.6.0"}')):
            target = self.targets / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(payload)
        changed = _find_changed_target_roles(repo, str(empty), str(self.targets))
        self.assertEqual(changed, {"channels", "releases"})
        for role in changed:
            self.assertTrue(repo.update_targets(role))
            self.sign(role, "releases-1")
            self.assertTrue(repo.status(role)[0].valid)

        published = self.base / "published"
        with patch.dict(os.environ, {"CRYPTO_SIGNER_PATH_PREFIX": str(self.keys)}):
            repo.do_snapshot(True)
            repo.do_timestamp(True)
        repo.build(str(published / "metadata"), str(published / "targets"))
        cache = self.base / "cache"
        cache.mkdir()
        downloads = self.base / "downloads"
        downloads.mkdir()
        updater = Updater(str(cache), "https://test.invalid/metadata/",
                          str(downloads), "https://test.invalid/targets/",
                          fetcher=StaticFetcher(published),
                          bootstrap=(published / "metadata" / "1.root.json").read_bytes())
        updater.refresh()
        for path in ("channels/stable.json", "releases/1.6.0.json"):
            target = updater.get_targetinfo(path)
            self.assertIsNotNone(target)
            result = updater.download_target(target)
            self.assertEqual(Path(result).read_bytes(), (self.targets / path).read_bytes())

        # A fresh online key cannot sign until the offline root authorizes it.
        old_root = signing.load("root", self.metadata)
        replacement = self.base / "replacement"
        signing.keygen(replacement, "online", None)
        with patch.dict(os.environ, {"CRYPTO_SIGNER_PATH_PREFIX": str(replacement)}):
            with self.assertRaises(UnsignedMetadataError):
                repo.do_snapshot(True)
        signing.rotate("online", old_root.signed.roles["timestamp"].keyids[0],
                       replacement / "online.pub.pem", self.metadata)
        self.sign("root", "root-1")
        self.sign("root", "root-2")
        with patch.dict(os.environ, {"CRYPTO_SIGNER_PATH_PREFIX": str(replacement)}):
            repo.do_snapshot(True)
            repo.do_timestamp(True)
        repo.build(str(published / "metadata"), str(published / "targets"))
        # Existing clients create a fresh updater session using their cache.
        updater = Updater(str(cache), "https://test.invalid/metadata/",
                          str(downloads), "https://test.invalid/targets/",
                          fetcher=StaticFetcher(published), bootstrap=None)
        updater.refresh()
        self.assertIsNotNone(updater.get_targetinfo("channels/stable.json"))


if __name__ == "__main__":
    unittest.main()
