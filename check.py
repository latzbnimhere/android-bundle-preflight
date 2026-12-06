#!/usr/bin/env python3
"""Offline Android package preflight; never signs, installs, or publishes."""
import argparse, hashlib, json, os, re, struct, shutil, stat, subprocess, sys, tempfile, zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

PAGE = 16384
MAX_HEADER = 64 * 1024
MAX_ARCHIVE = 2 * 1024**3
KNOWN_32 = {"armeabi-v7a", "armeabi", "x86"}
MACHINES = {"arm64-v8a": 183, "x86_64": 62}
NS = "{http://schemas.android.com/apk/res/android}"

def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def elf_ok(head, length, machine):
    if len(head) < 64 or head[:7] != b"\x7fELF\x02\x01\x01":
        return False
    kind, actual, version = struct.unpack_from("<HHI", head, 16)
    start = struct.unpack_from("<Q", head, 32)[0]
    ehsize, stride, count = struct.unpack_from("<HHH", head, 52)
    if (kind,actual,version,ehsize,stride) != (3,machine,1,64,56) or count < 1 or start < 64 or start + count*stride > length:
        return False
    if count > 128 or start + count*stride > len(head):
        return None
    found = False
    for i in range(count):
        typ, _, off, va, _, files, ram, align = struct.unpack_from("<IIQQQQQQ",head,start+i*stride)
        if typ != 1:
            continue
        if ram > 0: found = True
        if va + ram > 2**64 or align < PAGE or align & (align-1) or (va-off) % align or files > ram or off + files > length:
            return False
    return found

def member_find(info, bundle):
    path = info.filename.split("/")
    if bundle and len(path) == 4:
        path = path[1:]
    if len(path) == 3 and path[0] == "lib" and path[1] in MACHINES and path[2].endswith(".so"):
        return path[1]
    return None

def native_entry(info, bundle):
    if not info.filename.lower().endswith(".so"):
        return None
    known=member_find(info,bundle)
    path=info.filename.split("/")
    if bundle and len(path)==4:
        path=path[1:]
    if known:
        return known
    if len(path)==3 and path[0]=="lib" and path[1] in KNOWN_32:
        return None
    return "UNCLASSIFIED"

def long_version(low, major=None):
    if low is None:
        return None
    try:
        def parse(v): return int(v,16) if v.lower().startswith("0x") else int(v,10)
        l=parse(low)
        m=parse(major) if major is not None else 0
        if not (0 <= l <= 0xffffffff and 0 <= m <= 0x7fffffff):
            return None
        return str((m << 32) | l)
    except (ValueError,AttributeError):
        return None

def apk_xml_identity(raw):
    root=re.split(r"(?m)^\s*E: manifest[^\n]*\n",raw,maxsplit=1)
    if len(root)!=2:
        return None
    attrs=re.split(r"(?m)^\s*[EN]: ",root[1],maxsplit=1)[0]
    pkg=re.search(r'(?m)^\s*A: package="([^"]+)"',attrs)
    low=re.search(r"(?m)^\s*A: http://schemas.android.com/apk/res/android:versionCode\([^)]*\)=([^\s]+)",attrs)
    major=re.search(r"(?m)^\s*A: http://schemas.android.com/apk/res/android:versionCodeMajor\([^)]*\)=([^\s]+)",attrs)
    if not pkg or not low or ("versionCodeMajor" in attrs and not major):
        return None
    return pkg[1],long_version(low[1],major[1] if major else None)

def run(tool, *args):
    if not tool:
        return None
    try:
        p = subprocess.run([*tool,*args], capture_output=True, text=True, errors="replace", timeout=60,
                           env={**os.environ,"LC_ALL":"C","LANG":"C"})
    except (OSError,subprocess.TimeoutExpired):
        return None
    if p.returncode and ("Unable to locate a Java Runtime" in p.stderr or "JAVA_HOME is not set" in p.stderr
                         or re.search(r"(?im)^(?:error:\s*)?(?:unknown|unrecognized|invalid) (?:option|flag|argument)\b", p.stderr)):
        return None
    return p.returncode, p.stdout

def assess(args):
    src=args.artifact
    if src.suffix.lower() not in (".apk",".aab"):
        return snapshot_unknown("expected .apk or .aab")
    try:
        # Only a regular existing file. A single open handle is used to read the
        # snapshot; the caller's path is never reopened by Android/Java tools.
        if not src.is_file():
            return snapshot_unknown("source unavailable or not a regular file")
        with src.open("rb") as origin, tempfile.TemporaryDirectory(prefix="android-release-snapshot-") as path:
            info=os.fstat(origin.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size>MAX_ARCHIVE:
                return snapshot_unknown("input type or local 2 GiB snapshot limit")
            if shutil.disk_usage(path).free < info.st_size + (128 << 20):
                return snapshot_unknown("not enough free space for private snapshot")
            fn=Path(path)/("artifact"+src.suffix.lower())
            h=hashlib.sha256()
            copied=0
            with fn.open("xb") as copy:
                while block:=origin.read(1<<20):
                    copied+=len(block)
                    if copied>info.st_size: return snapshot_unknown("source changed while copying")
                    h.update(block)
                    copy.write(block)
            after=os.fstat(origin.fileno())
            if copied!=info.st_size or (info.st_size,info.st_ctime_ns,info.st_mtime_ns)!=(after.st_size,after.st_ctime_ns,after.st_mtime_ns):
                return snapshot_unknown("source changed while copying")
            fn.chmod(0o400)
            return assess_snapshot(args,fn,h.hexdigest())
    except OSError:
        return snapshot_unknown("could not create or read private snapshot")

def snapshot_unknown(detail):
    return {"scope":"STATIC_PREFLIGHT_ONLY","sha256":None,"overall":"UNKNOWN",
            "checks":{"snapshot":{"status":"UNKNOWN","detail":detail}},
            "not_tested":["device runtime","Google Play readiness","FPS","privacy and policy"]}

def assess_snapshot(args, fn, initial):
    checks = {}
    def note(k, state, detail): checks[k] = {"status":state,"detail":detail}
    def bool_result(k, ok, detail): note(k,"PASS" if ok else "FAIL",detail)
    def ext(k, result, detail): note(k,"UNKNOWN" if result is None else "PASS" if result[0] == 0 else "FAIL",detail)
    out = {"scope":"STATIC_PREFLIGHT_ONLY","sha256":None,"checks":checks,
           "not_tested":["device runtime","Google Play readiness","FPS","privacy and policy"]}
    def finish():
        states = [x["status"] for x in checks.values()]
        out["overall"] = "FAIL" if "FAIL" in states else "UNKNOWN" if "UNKNOWN" in states else "PASS"
        return out
    bundle = fn.suffix.lower()==".aab"
    if not fn.is_file() or fn.suffix.lower() not in (".apk",".aab"):
        bool_result("input",False,"expected a regular .apk or .aab")
        return finish()
    out["sha256"] = initial
    if digest(fn)!=initial: return snapshot_unknown("snapshot digest mismatch")
    try:
        with zipfile.ZipFile(fn) as z:
            rows=z.infolist()
            required="base/manifest/AndroidManifest.xml" if bundle else "AndroidManifest.xml"
            names=[i.filename for i in rows]
            def unsafe(n):
                return "\\" in n or n.startswith("/") or any(p in (".","..") for p in n.split("/"))
            ok=required in names and len(names)==len(set(names)) and not any(map(unsafe,names))
            bool_result("archive",ok,"required manifest and unique safe entry names")
            if not ok: return finish()
            bad=[]; unknown=[]; total=0; sig_entries=any(re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)",n,re.I) for n in names)
            for row in rows:
                abi=native_entry(row,bundle)
                if not abi: continue
                if abi=="UNCLASSIFIED":
                    unknown.append(row.filename)
                    continue
                total+=1
                with z.open(row) as f: valid=elf_ok(f.read(MAX_HEADER),row.file_size,MACHINES[abi])
                if valid is None: unknown.append(row.filename)
                elif not valid: bad.append(row.filename)
            note("elf_16k","FAIL" if bad else "UNKNOWN" if unknown else "PASS",{"native_libraries_64bit":total,"failed":bad,"unclassified_or_outside_local_limit":unknown,"detail":"64-bit native libraries not present in inspected paths (N/A)" if not (total or unknown) else "64-bit PT_LOAD checks"})
    except (ValueError,RuntimeError,OSError,zipfile.BadZipFile,NotImplementedError):
        bool_result("archive",False,"unreadable ZIP or native entry")
        return finish()
    sdk = args.build_tools.resolve() if args.build_tools else None
    def sdk_tool(name): return [str(sdk/name)] if sdk else None
    bt = ([str(args.bundletool_bin.resolve())] if args.bundletool_bin else
          [str(args.java),"-jar",str(args.bundletool.resolve())] if args.bundletool else None)
    if bundle:
        ext("bundletool_validate",run(bt,"validate","--bundle="+str(fn)),"bundletool validate")
        cr=run(bt,"dump","config","--bundle="+str(fn)) if total or unknown else (0,"No native libraries")
        note("zip_16k","UNKNOWN" if cr is None or cr[0] else "PASS" if not (total or unknown) or re.findall(r"PAGE_ALIGNMENT_\d+K",cr[1]) == ["PAGE_ALIGNMENT_16K"] else "FAIL","AAB delivery config; does not check generated APK")
        mr=run(bt,"dump","manifest","--bundle="+str(fn),"--module=base")
        identity=None
        if mr is not None and mr[0]==0:
            try:
                root=ET.fromstring(mr[1].strip())
                identity=(root.get("package"),long_version(root.get(NS+"versionCode"),root.get(NS+"versionCodeMajor")))
                if root.tag!="manifest": identity=None
            except ET.ParseError: pass
        if not sig_entries:
            bool_result("signature",False,"unsigned AAB: no JAR signature block")
        else:
            verify=[str(args.jarsigner)] if args.jarsigner else None
            cmd=("-J-Duser.language=en","-J-Duser.country=US","-verify","-strict")
            src=getattr(args,"aab_signer_cert",None)
            if not src:
                sr=run(verify,*cmd,str(fn))
                note("signature","PASS" if sr and sr[0]==0 and "jar verified." in sr[1].lower() else "UNKNOWN",
                     "strict JAR verification; untrusted signer or unavailable verification is UNKNOWN")
            else:
                try:
                    with src.open("rb") as fh: cert=fh.read(16385)
                except OSError:
                    cert=b""
                if not cert:
                    note("signature","UNKNOWN","public DER certificate could not be read")
                elif not args.cert_sha256:
                    note("signature","UNKNOWN","pinning requires an independently known SHA-256")
                elif len(cert)>16384 or cert[0]!=0x30 or hashlib.sha256(cert).hexdigest()!=args.cert_sha256:
                    note("signature","FAIL","public DER certificate does not match the supplied pin")
                else:
                    with tempfile.TemporaryDirectory(prefix="android-release-public-trust-") as work:
                        public=Path(work)/"pinned.der"
                        public.write_bytes(cert)
                        trust=Path(work)/"public.p12"
                        alias="expected-release-signer"
                        # The password is for an ephemeral public-cert-only truststore, not a key.
                        passphrase="release-preflight-public-only"
                        kr=run([str(args.keytool)] if args.keytool else None,
                               "-importcert","-noprompt","-storetype","PKCS12","-alias",alias,
                               "-file",str(public),"-keystore",str(trust),"-storepass",passphrase)
                        sr=run(verify,*cmd,"-storetype","PKCS12","-keystore",str(trust),
                               "-storepass",passphrase,str(fn),alias) if kr and kr[0]==0 else None
                        note("signature","UNKNOWN" if sr is None else
                             "PASS" if sr[0]==0 and "jar verified." in sr[1].lower() else "FAIL",
                             "strict JAR verification against a pinned public certificate")
        kr=run([str(args.keytool)] if args.keytool else None,"-J-Duser.language=en","-J-Duser.country=US","-printcert","-jarfile",str(fn)) if sig_entries else None
        # Chains/multiple matches deliberately never produce a certificate PASS.
        certs=re.findall(r"(?im)^\s*SHA256:\s*([0-9a-f:]{64,95})\s*$",kr[1]) if kr and kr[0]==0 else []
    else:
        ext("zip_16k",run(sdk_tool("zipalign"),"-c","-P","16","-v","4",str(fn)),"APK Zip alignment")
        mr=run(sdk_tool("aapt2"),"dump","xmltree","--file","AndroidManifest.xml",str(fn))
        identity=apk_xml_identity(mr[1]) if mr and mr[0]==0 else None
        sr=run(sdk_tool("apksigner"),"verify","--print-certs",str(fn))
        ext("signature",sr,"APK signing schemes checked by apksigner")
        certs=re.findall(r"(?im)^Signer #\d+ certificate SHA-256 digest:\s*([0-9a-f:]{64,95})\s*$",sr[1]) if sr and sr[0]==0 else []
    if not identity or not all(identity):
        note("identity","UNKNOWN","official manifest tool unavailable or output unrecognized")
    elif not args.package or args.version_code is None:
        note("identity","UNKNOWN",{"package":identity[0],"version_code":identity[1],"detail":"supply both expected values"})
    else:
        bool_result("identity",tuple(map(str, identity))==(args.package,str(args.version_code)),
                    {"package":identity[0],"version_code":identity[1]})
    if not bundle and len(certs)>1 and checks["signature"]["status"]=="PASS":
        bool_result("expected_signer",False,"multiple APK signers; policy requires exactly one")
    elif not args.cert_sha256 or len(certs)!=1 or checks["signature"]["status"]!="PASS":
        note("expected_signer","UNKNOWN","a verified signature with exactly one digest and an expected signer are required")
    else:
        bool_result("expected_signer",certs[0].replace(":","").lower()==args.cert_sha256,"verified signer SHA-256 vs supplied fingerprint")
    bool_result("input_stable",digest(fn)==initial,"inspected private snapshot SHA-256 unchanged")
    return finish()

SUMMARY_KEYS = frozenset(("snapshot","input","archive","elf_16k","zip_16k",
                          "bundletool_validate","signature","identity",
                          "expected_signer","input_stable"))
SUMMARY_STATES = frozenset(("PASS","FAIL","UNKNOWN"))

def public_summary(result):
    """Only fixed field names and enumerated values may cross this boundary."""
    def state(value):
        return value if isinstance(value,str) and value in SUMMARY_STATES else "UNKNOWN"
    return {"scope":"STATIC_PREFLIGHT_ONLY","overall":state(result.get("overall")),
            "checks":{key:state(result["checks"][key].get("status"))
                      for key in sorted(SUMMARY_KEYS.intersection(result["checks"]))}}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("artifact",type=Path)
    p.add_argument("--package")
    p.add_argument("--version-code",type=int)
    p.add_argument("--cert-sha256")
    p.add_argument("--build-tools",type=Path)
    g=p.add_mutually_exclusive_group()
    g.add_argument("--bundletool",type=Path,help="trusted bundletool JAR")
    g.add_argument("--bundletool-bin",type=Path,help="trusted installed bundletool command")
    p.add_argument("--java",type=Path,default=Path("/usr/bin/java"))
    p.add_argument("--jarsigner",type=Path)
    p.add_argument("--keytool",type=Path)
    p.add_argument("--public-summary",action="store_true",help="only fixed check names and statuses; omit identifiers and hashes")
    p.add_argument("--aab-signer-cert",type=Path,help="independently pinned DER public upload certificate; never a keystore")
    a=p.parse_args()
    if a.cert_sha256:
        a.cert_sha256=a.cert_sha256.replace(":","").lower()
        if not re.fullmatch(r"[0-9a-f]{64}",a.cert_sha256): p.error("invalid expected certificate fingerprint")
    out=assess(a)
    print(json.dumps(public_summary(out) if a.public_summary else out,indent=2,ensure_ascii=False))
    return {"PASS":0,"FAIL":1,"UNKNOWN":2}[out["overall"]]

if __name__=="__main__":
    sys.exit(main())
