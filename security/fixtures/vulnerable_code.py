"""INTENTIONALLY VULNERABLE. Scanner test fixture only - never imported, built or deployed."""
import hashlib
import os
import pickle
import subprocess

import yaml

DB_PASSWORD = "fictitious-password"


def find_user(db, name):
    return db.execute(f"SELECT * FROM users WHERE username = '{name}'")


def ping(host):
    subprocess.run("ping -c1 " + host, shell=True)
    os.system("echo " + host)


def calc(expr):
    return eval(expr)


def load(blob, text):
    return pickle.loads(blob), yaml.load(text)


def weak(password):
    return hashlib.md5(password.encode()).hexdigest()


def serve(app):
    app.run(host="0.0.0.0", debug=True)
