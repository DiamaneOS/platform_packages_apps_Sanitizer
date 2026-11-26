#!/usr/bin/env python3
# Copyright (C) 2026 DiamaneOS
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""aidl_plain_java.py OUT.srcjar FILE.aidl...: the decode service's API as plain Java for host tests.

Each structured parcelable becomes a class with its fields (public, with their defaults), each interface an
interface with its constants only. No android.os classes are needed, so DecodeChecks, which reads only fields and
constants, compiles and runs on the build machine against the contract's own files. Types other than the primitives
and String become Object."""

import re
import sys
import zipfile

PLAIN = {"int", "long", "boolean", "float", "double", "byte", "char", "String"}


def java_type(t):
    base, arr = (t[:-2], "[]") if t.endswith("[]") else (t, "")
    return (base if base in PLAIN else "Object") + arr


def convert(path):
    text = open(path, encoding="utf-8").read()
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    pkg = re.search(r"\bpackage\s+([\w.]+)\s*;", text).group(1)
    m = re.search(r"\b(parcelable|interface)\s+(\w+)\s*\{(.*)\}", text, flags=re.S)
    if not m:
        return None
    kind, name, body = m.groups()
    out = ["package %s;" % pkg, "", "/** Generated from %s.aidl for host tests (aidl_plain_java.py). */" % name]
    out.append("public %s %s {" % ("final class" if kind == "parcelable" else "interface", name))
    for stmt in body.split(";"):
        s = re.sub(r"@\w+(\([^)]*\))?", " ", stmt).strip()
        if not s or "(" in s:
            continue
        c = re.fullmatch(r"const\s+([\w.]+(?:\[\])?)\s+(\w+)\s*=\s*(.+)", s, flags=re.S)
        if c:
            t, n, v = c.groups()
            prefix = "    " if kind == "interface" else "    public static final "
            out.append("%s%s %s = %s;" % (prefix, java_type(t), n, " ".join(v.split())))
            continue
        f = re.fullmatch(r"([\w.]+(?:\[\])?)\s+(\w+)(?:\s*=\s*(.+))?", s, flags=re.S)
        if f and kind == "parcelable":
            t, n, v = f.groups()
            out.append("    public %s %s%s;" % (java_type(t), n, " = " + " ".join(v.split()) if v else ""))
    out.append("}")
    return pkg.replace(".", "/") + "/" + name + ".java", "\n".join(out) + "\n"


def main():
    out, files = sys.argv[1], sys.argv[2:]
    with zipfile.ZipFile(out, "w") as z:
        for f in sorted(files):
            r = convert(f)
            if r:
                info = zipfile.ZipInfo(r[0], date_time=(2008, 1, 1, 0, 0, 0))
                z.writestr(info, r[1])


if __name__ == "__main__":
    main()
