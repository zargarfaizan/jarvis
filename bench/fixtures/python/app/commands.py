"""Operational helpers exposed through the admin panel."""

import os
import subprocess


def ping_host(host):
    return subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)


def ping_host_args(host):
    return subprocess.run(["ping", "-c", "1", host], capture_output=True)


def backup_folder(path):
    return os.system("tar czf /backups/backup.tgz " + path)


def git_version():
    return subprocess.run("git --version", shell=True, capture_output=True)
