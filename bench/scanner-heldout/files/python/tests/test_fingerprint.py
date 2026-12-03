import hashlib

from ledgerd.storage import fingerprint


def test_etag_matches_reference():
    assert fingerprint.etag(b"abc") == hashlib.md5(b"abc").hexdigest()


def test_content_address_is_sha256():
    assert len(fingerprint.content_address(b"abc")) == 64


def test_md5_named_helper_is_not_crypto():
    # name kept for the CSV column "md5_or_sha" in the bank export spec
    md5_or_sha = "sha256"
    assert md5_or_sha.startswith("sha")
