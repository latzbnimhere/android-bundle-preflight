import argparse, struct, tempfile, unittest, warnings, zipfile
from pathlib import Path
from unittest.mock import patch
import check

SHA = "f"*64

def elf(align=16384, machine=183, off=0, addr=0, typ=1):
    buf=bytearray(128)
    buf[:7]=b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI",buf,16,3,machine,1)
    struct.pack_into("<Q",buf,32,64)
    struct.pack_into("<HHH",buf,52,64,56,1)
    struct.pack_into("<IIQQQQQQ",buf,64,typ,5,off,addr,0,128,128,align)
    return bytes(buf)

def fake(tool,*args):
    if tool is None: return None
    if "xmltree" in args: return 0,'  E: manifest (line=1)\n    A: package="example.demo"\n    A: http://schemas.android.com/apk/res/android:versionCode(0x0101021b)=8\n'
    if "--print-certs" in args: return 0,f"Signer #1 certificate SHA-256 digest: {SHA}\n"
    if "config" in args: return 0,'{ "alignment": "PAGE_ALIGNMENT_16K" }'
    if "manifest" in args: return 0,'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="example.demo" android:versionCode="8"/>'
    return 0,""

class Acceptance(unittest.TestCase):
    def package(self, name="sample.apk", lib=None, duplicate=False, extra=None):
        temp=tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        path=Path(temp.name,name)
        bundle=name.endswith(".aab")
        manifest="base/manifest/AndroidManifest.xml" if bundle else "AndroidManifest.xml"
        prefix="base/" if bundle else ""
        with warnings.catch_warnings(), zipfile.ZipFile(path,"w") as z:
            warnings.simplefilter("ignore")
            z.writestr(manifest,b"synthetic placeholder")
            if duplicate: z.writestr(manifest,b"duplicate")
            if lib is not None: z.writestr(prefix+"lib/arm64-v8a/test.so",lib)
            if extra: z.writestr(*extra)
        return argparse.Namespace(artifact=path,build_tools=Path("/nonexec/sdk"),bundletool=None,
            bundletool_bin=Path("/nonexec/bundletool"),java=Path("/nonexec/java"),keytool=None,jarsigner=None,
            package="example.demo",version_code=8,cert_sha256=SHA)

    def test_elf_alignment(self):
        self.assertTrue(check.elf_ok(elf(),128,183))
        self.assertFalse(check.elf_ok(elf(4096),128,183))
        self.assertFalse(check.elf_ok(elf(addr=4096),128,183))
        self.assertFalse(check.elf_ok(elf(machine=62),128,183))
        self.assertFalse(check.elf_ok(elf(typ=0),128,183))
        self.assertIsNone(check.elf_ok(elf()[:80],128,183))
        self.assertFalse(check.elf_ok(elf(),127,183))

    @patch("check.run", fake)
    def test_apk_match(self):
        result=check.assess(self.package(lib=elf()))
        self.assertEqual(result["overall"],"PASS")
        self.assertIn("device runtime",result["not_tested"])

    @patch("check.run", fake)
    def test_wrong_certificate(self):
        a=self.package(); a.cert_sha256="0"*64
        self.assertEqual(check.assess(a)["checks"]["expected_signer"]["status"],"FAIL")

    @patch("check.run", fake)
    def test_wrong_version(self):
        a=self.package(); a.version_code=9
        self.assertEqual(check.assess(a)["checks"]["identity"]["status"],"FAIL")

    @patch("check.run", fake)
    def test_unsigned_bundle_not_pass(self):
        result=check.assess(self.package("sample.aab",elf()))
        self.assertEqual(result["overall"],"FAIL")
        self.assertEqual(result["checks"]["signature"]["status"],"FAIL")

    @patch("check.run", fake)
    def test_missing_reference_is_unknown(self):
        a=self.package(); a.cert_sha256=None
        self.assertEqual(check.assess(a)["overall"],"UNKNOWN")

    def test_duplicate_and_traversal(self):
        for a in (self.package(duplicate=True),self.package(extra=("../no",b"bad"))):
            self.assertEqual(check.assess(a)["checks"]["archive"]["status"],"FAIL")

    @patch("check.run", fake)
    def test_bad_lib_fails_despite_good_tools(self):
        self.assertEqual(check.assess(self.package(lib=elf(4096)))["overall"],"FAIL")

    def test_missing_tools_unknown(self):
        a=self.package(); a.build_tools=None
        self.assertEqual(check.assess(a)["overall"],"UNKNOWN")

    def test_unclassified_payload_is_unknown(self):
        with patch("check.run",fake):
            a=self.package(extra=("assets/native/provider.so",elf()))
            self.assertEqual(check.assess(a)["checks"]["elf_16k"]["status"],"UNKNOWN")

    def test_long_version_and_overflow(self):
        xml='  E: manifest (line=1)\n    A: package="example.demo"\n    A: http://schemas.android.com/apk/res/android:versionCode(0x0101021b)=8\n    A: http://schemas.android.com/apk/res/android:versionCodeMajor(0x01010576)=0x1\n'
        self.assertEqual(check.apk_xml_identity(xml),("example.demo","4294967304"))
        self.assertFalse(check.elf_ok(elf(addr=0xffffffffffffc000)[:104]+struct.pack("<Q",65536)+elf()[112:],128,183))
        empty=bytearray(elf())
        struct.pack_into("<QQ",empty,96,0,0)
        self.assertFalse(check.elf_ok(bytes(empty),128,183))

    def test_origin_swap_cannot_change_inspected_bytes(self):
        arg=self.package(lib=elf())
        original=arg.artifact.read_bytes()
        replacement=self.package(lib=elf(4096)).artifact.read_bytes()
        seen=[]
        def checking(tool,*args):
            path=Path(args[-1])
            self.assertNotEqual(path,arg.artifact)
            arg.artifact.write_bytes(replacement)
            self.assertEqual(path.read_bytes(),original)
            arg.artifact.write_bytes(original)
            seen.append(path)
            return fake(tool,*args)
        with patch("check.run",checking):
            self.assertEqual(check.assess(arg)["overall"],"PASS")
        self.assertEqual(len(set(seen)),1)
        self.assertEqual(len(seen),3)

    def test_one_matching_fingerprint_is_not_enough_for_two_apk_signers(self):
        def two(tool,*args):
            if "--print-certs" in args:
                return 0,f"Signer #1 certificate SHA-256 digest: {SHA}\nSigner #2 certificate SHA-256 digest: {'0'*64}\n"
            return fake(tool,*args)
        with patch("check.run",two):
            self.assertEqual(check.assess(self.package())["checks"]["expected_signer"]["status"],"FAIL")

    def test_public_summary_allowlist_and_status_values(self):
        result={"scope":"/path/fixture-private","overall":"PASS","sha256":"private-digest",
                "checks":{"identity":{"status":"PASS","detail":{"package":"org.example.secret.fixture"}},
                          "elf_16k":{"status":"FAIL","detail":["assets/secret-fixture.so"]},
                          "private-key-name":{"status":"PASS"},
                          "signature":{"status":"attacker-supplied-string"}}}
        self.assertEqual(check.public_summary(result),{"scope":"STATIC_PREFLIGHT_ONLY",
            "overall":"PASS","checks":{"identity":"PASS","elf_16k":"FAIL","signature":"UNKNOWN"}})

if __name__=="__main__": unittest.main()
