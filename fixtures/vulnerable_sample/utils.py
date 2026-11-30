"""Deliberately vulnerable helpers (CodeGuard AI fixture)."""

import os
import pickle
import random

import yaml


def load_config(raw: str):
    # VULN-09: yaml.load without SafeLoader executes arbitrary YAML tags
    return yaml.load(raw)


def restore_session(blob: bytes):
    # VULN-10: pickle deserialization of untrusted bytes
    return pickle.loads(blob)


def archive(path: str):
    # VULN-11: os.system always goes through the shell
    return os.system("tar -czf backup.tar.gz " + path)


def reset_token() -> str:
    # VULN-12: predictable PRNG used to mint a security token
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(random.choice(alphabet) for _ in range(24))
