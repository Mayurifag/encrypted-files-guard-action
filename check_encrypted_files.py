import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import namedtuple

GIT_CRYPT_HEADER = b"\0GITCRYPT\0"
EJSON_VALUE = re.compile(r"EJ\[[0-9]+:[A-Za-z0-9+/=]+(?::[A-Za-z0-9+/=]+)*\]")
GIT_ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_TRACE")}
GIT_ENV["GIT_NO_REPLACE_OBJECTS"] = "1"
GIT_ENV["GIT_FLUSH"] = "0"
Target = namedtuple("Target", "path oid git_crypt attributes_file")


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def reject_constant(_):
    raise ValueError


def render_path(path):
    return "$" + "".join(
        f".{key}"
        if isinstance(key, str) and key.isascii() and key.isidentifier()
        else f"[{json.dumps(key)}]"
        for key in path
    )


def is_v2_session(key, value):
    if not key.startswith("_ejson_v2_session_") or len(value) != 2220:
        return False
    try:
        encapsulation = base64.b64decode(value, validate=True)
    except ValueError:
        return False
    session_id = hashlib.sha384(encapsulation).hexdigest()[:32]
    return len(encapsulation) == 1665 and key == f"_ejson_v2_session_{session_id}"


def validate_ejson(data):
    document = json.loads(
        data.decode("utf-8-sig"),
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
    )
    if not isinstance(document, dict):
        return ["top-level value is not an object"]

    issues = []
    public_key = document.get("_public_key")
    if not isinstance(public_key, str) or not public_key:
        issues.append("missing valid _public_key")
    v2 = isinstance(public_key, str) and public_key.startswith("v2:")

    encrypted = False

    def visit(value, path):
        nonlocal encrypted
        items = value.items() if isinstance(value, dict) else enumerate(value)
        for key, child in items:
            if key == "_private_key":
                issues.append(
                    f"contains _private_key at {render_path(path)}._private_key"
                )
            if isinstance(child, (dict, list)):
                visit(child, (*path, key))
            elif isinstance(child, str):
                if key == "_private_key" or (not path and key == "_public_key"):
                    continue
                if not path and v2 and is_v2_session(key, child):
                    continue
                if EJSON_VALUE.fullmatch(child):
                    encrypted = True
                else:
                    issues.append(f"plaintext string at {render_path((*path, key))}")

    visit(document, ())
    if not encrypted:
        issues.append("contains no encrypted EJSON values")
    return issues


def abort(message):
    print(f"error: {message}", file=sys.stderr)
    sys.exit(2)


def git(args, error, data=None):
    result = subprocess.run(
        ["git", *args],
        input=data,
        capture_output=True,
        check=False,
        env=GIT_ENV,
    )
    if result.returncode or (args[0] == "check-attr" and result.stderr):
        abort(error)
    return result.stdout


def tracked_files():
    root = git(["rev-parse", "--show-cdup"], "not a git repository")
    if not root:
        abort("not a git work tree")
    root = root.removesuffix(b"\n")
    tracked = git(
        ["ls-files", "--stage", "-z", "--full-name", "--", root or b"."],
        "could not list tracked files",
    )
    records = tracked.split(b"\0")
    records.pop()
    if not records:
        return
    prefix = root.rstrip(b"/") + b"/" if root else b""
    names = b"\0".join(prefix + record.partition(b"\t")[2] for record in records)
    attributes = git(
        ["check-attr", "--cached", "-z", "filter", "--stdin"],
        "could not check Git attributes",
        names + b"\0",
    )
    fields = attributes.split(b"\0")
    if len(fields) != 3 * len(records) + 1:
        abort("incomplete Git attributes")
    for record, name, value in zip(records, fields[::3], fields[2::3]):
        metadata, _, path = record.partition(b"\t")
        if name != prefix + path:
            abort("inconsistent Git attributes")
        git_crypt = value == b"git-crypt" or value.startswith(b"git-crypt-")
        attributes_file = path == b".gitattributes" or path.endswith(b"/.gitattributes")
        if not git_crypt and not attributes_file and not path.endswith(b".ejson"):
            continue
        mode, oid, stage = metadata.split()
        if stage != b"0":
            abort("inconsistent Git index")
        if mode not in (b"100644", b"100755"):
            oid = None
        yield Target(path, oid, git_crypt, attributes_file)


def read_blob(stream, oid, read_contents):
    header = stream.readline().split()
    if len(header) != 3 or header[:2] != [oid, b"blob"] or not header[2].isdigit():
        abort("could not read indexed blob")
    size = int(header[2])
    data = stream.read(min(size, len(GIT_CRYPT_HEADER)))
    if read_contents and data != GIT_CRYPT_HEADER:
        data += stream.read(size - len(data))
    remaining = size - len(data)
    while remaining:
        chunk = stream.read(min(remaining, 65536))
        if not chunk:
            abort("incomplete indexed blob")
        remaining -= len(chunk)
    if stream.read(1) != b"\n":
        abort("incomplete indexed blob")
    return data


def check_file(stream, target):
    if target.oid is None:
        return ["not a regular file"]
    ejson = target.path.endswith(b".ejson")
    data = read_blob(stream, target.oid, ejson or target.attributes_file)
    if target.attributes_file and b"\0" in data:
        return ["invalid binary Git attributes"]
    if data == GIT_CRYPT_HEADER:
        return []
    issues = []
    if target.git_crypt:
        issues.append("missing git-crypt encrypted file header")
    if ejson:
        try:
            issues.extend(validate_ejson(data))
        except (ValueError, RecursionError):
            issues.append("invalid JSON")
    return issues


def failures(files):
    if not files:
        return
    with tempfile.TemporaryFile() as requests:
        for target in files:
            if target.oid is not None:
                requests.write(target.oid + b"\n")
        requests.seek(0)
        with subprocess.Popen(
            ["git", "cat-file", "--batch", "--buffer"],
            stdin=requests,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=GIT_ENV,
        ) as batch:
            for target in files:
                for issue in check_file(batch.stdout, target):
                    yield os.fsdecode(target.path), issue
        if batch.returncode:
            abort("could not read indexed blobs")


def main():
    files = list(tracked_files())
    failed = False
    for path, issue in failures(files):
        if not failed:
            print("Encrypted file guard failed:", file=sys.stderr)
            failed = True
        label = path if path.isprintable() else json.dumps(path)
        print(f"- {label}: {issue}".replace("##[", r"#\u0023["), file=sys.stderr)
    if failed:
        sys.exit(1)
    print("Encrypted file guard passed.")


if __name__ == "__main__":
    try:
        main()
    except OSError:
        abort("could not access Git repository")
