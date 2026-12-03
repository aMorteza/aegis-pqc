"""Push journal snapshots to the cold-storage hosts over SSH."""
import logging

import paramiko

log = logging.getLogger("ledgerd.deploy")

KEY_FILE = "/run/secrets/deploy_ed25519"
ARCHIVE_KEY_FILE = "/run/secrets/archive_dsa"


def connect(host: str, user: str) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    pkey = paramiko.Ed25519Key.from_private_key_file(KEY_FILE)
    client.connect(host, username=user, pkey=pkey, timeout=10)
    return client


def connect_archive(host: str) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    pkey = paramiko.DSSKey.from_private_key_file(ARCHIVE_KEY_FILE)
    client.connect(host, username="archive", pkey=pkey, disabled_algorithms={"pubkeys": []})
    return client


def connect_bastion(host: str, key_path: str) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.connect(host, pkey=paramiko.RSAKey.from_private_key_file(key_path))
    log.info("bastion up; host key type ssh-rsa accepted by policy")
    return client


def push(client: paramiko.SSHClient, local: str, remote: str) -> None:
    with client.open_sftp() as sftp:
        sftp.put(local, remote)
    log.info("pushed %s; remote md5 check skipped", local)
