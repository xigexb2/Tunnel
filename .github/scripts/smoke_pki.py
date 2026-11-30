"""为端到端验收建立独立的离线根与在线签发材料。"""

from shutil import copyfile
import subprocess


def create_root(directory, name, path_length):
    directory.mkdir(mode=0o700)
    config = directory / "openssl.cnf"
    config.write_text(
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = ca\n"
        "prompt = no\n"
        f"[dn]\nCN = {name}\n"
        "[ca]\n"
        f"basicConstraints = critical,CA:TRUE,pathlen:{path_length}\n"
        "keyUsage = critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier = hash\n",
        encoding="utf-8",
    )
    root_key = directory / "root.key"
    subprocess.run(
        (
            "openssl", "genpkey", "-algorithm", "EC",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-out", root_key,
        ),
        check=True, capture_output=True, timeout=40,
    )
    subprocess.run(
        (
            "openssl", "req", "-new", "-x509", "-key", root_key, "-days", "7",
            "-config", config,
            "-out", directory / "root.pem",
        ),
        check=True, capture_output=True, timeout=40,
    )


def create_seed(directory, server_command, *, enrollment=False):
    """签发可交给网关的 seed，报名根私钥留在其自己的离线目录。"""
    offline = directory / "offline-root"
    create_root(offline, "Tunnel Smoke Device CA", 1)
    seed = directory / "pki-seed"
    subprocess.run(
        (*server_command, "init-pki", "--offline-root", offline, "--pki", seed),
        check=True, capture_output=True, timeout=40,
    )
    if enrollment:
        enrollment_root = directory / "offline-enrollment"
        create_root(enrollment_root, "Tunnel Smoke Enrollment CA", 0)
        copyfile(enrollment_root / "root.pem", seed / "enrollment-root.pem")
    return seed
