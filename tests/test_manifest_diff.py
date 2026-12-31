"""Manifest comparison between two builds (permissions, exported components, settings)."""
import copy
import os
import shutil
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from autopsy.analyze import Autopsy, exported_components  # noqa: E402
from autopsy.diff import diff, manifest_changes, render  # noqa: E402

A = 'xmlns:android="http://schemas.android.com/apk/res/android"'
OLD = f"""<manifest {A} package="com.example.tvapp" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="30"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.RECORD_AUDIO"/>
  <application android:allowBackup="true">
    <activity android:name=".MainActivity" android:exported="true"/>
    <service android:name=".Sync" android:exported="true"/>
    <receiver android:name=".Implied"><intent-filter><action android:name="x"/></intent-filter></receiver>
    <service android:name=".Private" android:exported="false"/>
  </application></manifest>"""
NEW = f"""<manifest {A} package="com.example.tvapp" android:versionCode="2" android:versionName="2.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="com.google.android.gms.permission.AD_ID"/>
  <application android:allowBackup="false">
    <activity android:name=".MainActivity" android:exported="true"/>
    <service android:name=".Sync" android:exported="true" android:permission="com.example.SYNC"/>
    <receiver android:name=".Implied" android:exported="false"><intent-filter><action android:name="x"/></intent-filter></receiver>
    <provider android:name="com.example.tvapp.Epg" android:exported="true" android:readPermission="com.example.READ"/>
    <service android:name=".Private" android:exported="false"/>
  </application></manifest>"""


class ManifestDiff(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="seam-mdiff-")
        with zipfile.ZipFile(os.path.join(HERE, "fixtures", "base.apk")) as z:
            dex = z.read("classes.dex")
        cls.reports, cls.dirs = [], []
        for name, xml in (("old", OLD), ("new", NEW)):
            apk = os.path.join(cls.tmp, name + ".apk")
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("AndroidManifest.xml", xml)
                z.writestr("classes.dex", dex)
            out = os.path.join(cls.tmp, name)
            cls.reports.append(Autopsy(apk, out, log=lambda *a: None).run())
            cls.dirs.append(out)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_scan_to_diff(self):
        d = diff(*self.dirs)
        m = d["manifest"]
        self.assertEqual(m["permissions_added"], ["com.google.android.gms.permission.AD_ID"])
        self.assertEqual(m["permissions_removed"], ["android.permission.RECORD_AUDIO"])
        self.assertEqual([(c["name"], c["guard"]) for c in m["exported_added"]],
                         [("com.example.tvapp.Epg", "read=com.example.READ write=none")])
        # exported only through its intent filter in the old build, switched off in the new one
        self.assertEqual([c["name"] for c in m["exported_removed"]], ["com.example.tvapp.Implied"])
        self.assertEqual(m["exported_changed"], [{"kind": "service", "name": "com.example.tvapp.Sync",
                                                  "old": None, "new": "com.example.SYNC"}])
        self.assertEqual({s["setting"] for s in m["settings"]}, {"targetSdk", "allowBackup"})
        text = render(d)
        self.assertIn("- + permission `com.google.android.gms.permission.AD_ID`", text)
        self.assertIn("required permission none → com.example.SYNC", text)
        self.assertNotIn("Private", text)

    def test_same_manifest_reports_none(self):
        self.assertIn("## Manifest changes\n- none found\n", render(diff(self.dirs[0], self.dirs[0])))

    def test_unreadable_manifest_is_not_reported_as_removals(self):
        broken = copy.deepcopy(self.reports[1])
        broken["manifest"].update(permissions=[], exported_components=[])
        for mark in ({"errors": [{"stage": "manifest", "error": "x"}]},
                     {"warnings": ["AndroidManifest.xml is malformed (ValueError)"]}):
            m = manifest_changes(self.reports[0], {**broken, **mark})
            self.assertEqual((m["permissions_removed"], m["exported_removed"]), ([], []))
            self.assertIn("the new build's manifest", m["notes"][0])

    def test_scans_from_before_this_feature(self):
        old = copy.deepcopy(self.reports[0])
        del old["manifest"]["exported_components"]
        m = manifest_changes(old, self.reports[1])
        old["manifest"]["exported"] = [".MainActivity"]
        m = manifest_changes(old, self.reports[1])
        self.assertIn("com.example.tvapp.Epg", [c["name"] for c in m["exported_added"]])
        self.assertIn("re-scan both builds", m["notes"][0])
        old["manifest"]["exported"] = [f"c{i}" for i in range(40)]  # truncated: cannot be compared honestly
        m = manifest_changes(old, self.reports[1])
        self.assertEqual((m["exported_added"], m["exported_removed"]), ([], []))
        self.assertIn("not compared", m["notes"][0])

    def test_exported_through_a_bool_resource(self):
        class Res:
            values = {0x7F020001: True, 0x7F020002: False}
        comps = [{"kind": "service", "name": f"a.S{i}", "exported": f"@0x7f02000{i}", "has_filter": True}
                 for i in (1, 2, 3)]  # S3 has no such resource
        self.assertEqual([c["name"] for c in exported_components(comps, Res, "a")], ["a.S1"])
        self.assertEqual(exported_components(comps, None, "a"), [])


if __name__ == "__main__":
    unittest.main()
