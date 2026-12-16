package buildworker

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"testing"
)

func TestPinManifestUsesImmutableSourceCommit(t *testing.T){
	s:=Snapshot{}
	s.DeviceTree.RepositoryURL="https://github.com/LineageOS/android_device_test_device"
	s.DeviceTree.CommitSHA="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	s.ManifestProjects=[]manifestProjectLock{{Path:"device/test/device",Name:"LineageOS/android_device_test_device",RepositoryURL:s.DeviceTree.RepositoryURL,Revision:"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}
	manifest:=`<manifest><remote name="github" fetch="https://github.com/"/><default remote="github"/><project name="LineageOS/android_device_test_device" path="device/test/device" revision="lineage-22.2"/></manifest>`
	got,external,err:=pinManifest(manifest,s);if err!=nil{t.Fatal(err)};if len(external)!=0{t.Fatalf("expected source to be pinned by manifest, got %d external sources",len(external))}
	var decoded struct{Projects []struct{Name string `xml:"name,attr"`;Path string `xml:"path,attr"`;Revision string `xml:"revision,attr"`} `xml:"extend-project"`}
	if err:=xml.Unmarshal(got,&decoded);err!=nil{t.Fatal(err)}
	if len(decoded.Projects)!=1||decoded.Projects[0].Revision!=s.DeviceTree.CommitSHA||decoded.Projects[0].Path!="device/test/device"{t.Fatalf("unexpected pinned manifest: %s",got)}
}
func TestPinManifestRejectsUnreferencedPinnedRepository(t *testing.T){
	s:=Snapshot{};s.DeviceTree.RepositoryURL="https://github.com/LineageOS/not_in_manifest";s.DeviceTree.CommitSHA="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	manifest:=`<manifest><remote name="github" fetch="https://github.com/"/><default remote="github"/><project name="LineageOS/android_device_test_device" path="device/test/device"/></manifest>`
	_,external,err:=pinManifest(manifest,s);if err!=nil{t.Fatal(err)}
	if len(external)!=1||external[0].URL!=s.DeviceTree.RepositoryURL{t.Fatalf("expected external source checkout, got %#v",external)}
}

func TestPinManifestPinsEveryEnqueueTimeManifestProject(t *testing.T) {
	s := Snapshot{}
	s.DeviceTree.RepositoryURL = "https://github.com/LineageOS/device_test_device"
	s.DeviceTree.CommitSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	s.ManifestProjects = []manifestProjectLock{
		{Path: "build/make", Name: "LineageOS/android_build", RepositoryURL: "https://github.com/LineageOS/android_build", Revision: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		{Path: "frameworks/base", Name: "LineageOS/android_frameworks_base", RepositoryURL: "https://github.com/LineageOS/android_frameworks_base", Revision: "cccccccccccccccccccccccccccccccccccccccc"},
	}
	manifest := `<manifest><remote name="github" fetch="https://github.com/"/><default remote="github" revision="lineage-24.0"/><project name="LineageOS/android_build" path="build/make"/></manifest>`
	got, external, err := pinManifest(manifest, s)
	if err != nil { t.Fatal(err) }
	if len(external) != 1 { t.Fatalf("expected one unrelated device source to remain external: %#v", external) }
	var decoded struct {
		Projects []struct {
			Name string `xml:"name,attr"`
			Path string `xml:"path,attr"`
			Revision string `xml:"revision,attr"`
		} `xml:"extend-project"`
	}
	if err := xml.Unmarshal(got, &decoded); err != nil { t.Fatal(err) }
	if len(decoded.Projects) != 2 { t.Fatalf("expected two immutable project pins, got %d: %s", len(decoded.Projects), got) }
	if decoded.Projects[0].Revision != s.ManifestProjects[0].Revision || decoded.Projects[1].Revision != s.ManifestProjects[1].Revision {
		t.Fatalf("manifest revisions were not pinned: %s", got)
	}
}

func TestVerifyManifestProjectLockfileRejectsCheckoutDrift(t *testing.T) {
	s := Snapshot{}
	s.ManifestProjects = []manifestProjectLock{{Path: "frameworks/base", Name: "LineageOS/android_frameworks_base", RepositoryURL: "https://github.com/LineageOS/android_frameworks_base", Revision: "cccccccccccccccccccccccccccccccccccccccc"}}
	valid := sourceLockfile{SchemaVersion: 1, Projects: []lockedProject{{Path: "frameworks/base", Name: "LineageOS/android_frameworks_base", Revision: s.ManifestProjects[0].Revision}}}
	if err := verifyManifestProjectLockfile(valid, s, nil); err != nil { t.Fatalf("valid immutable checkout rejected: %v", err) }
	valid.Projects[0].Revision = "dddddddddddddddddddddddddddddddddddddddd"
	if err := verifyManifestProjectLockfile(valid, s, nil); err == nil { t.Fatal("expected upstream revision drift rejection") }
	if err := verifyManifestProjectLockfile(sourceLockfile{}, s, nil); err == nil { t.Fatal("expected missing manifest project rejection") }
}
func TestValidateManifestFileGraphRequiresEveryIncludedFile(t *testing.T) {
	files := []manifestFileSnapshot{
		{Path: "default.xml", Content: `<manifest><include name="snippets/lineage.xml"/></manifest>`},
		{Path: "snippets/lineage.xml", Content: `<manifest></manifest>`},
	}
	if err := validateManifestFileGraph("default.xml", files); err != nil { t.Fatalf("valid manifest graph rejected: %v", err) }
	if err := validateManifestFileGraph("default.xml", files[:1]); err == nil { t.Fatal("expected missing included file rejection") }
}

func TestValidateManifestFileGraphRejectsCycles(t *testing.T) {
	files := []manifestFileSnapshot{
		{Path: "default.xml", Content: `<manifest><include name="snippets/lineage.xml"/></manifest>`},
		{Path: "snippets/lineage.xml", Content: `<manifest><include name="default.xml"/></manifest>`},
	}
	if err := validateManifestFileGraph("default.xml", files); err == nil { t.Fatal("expected include cycle rejection") }
}
func TestVerifyManifestProjectLockfileRejectsUnexpectedProjects(t *testing.T) {
	s := Snapshot{}
	s.ManifestProjects = []manifestProjectLock{{Path: "frameworks/base", Name: "LineageOS/android_frameworks_base", RepositoryURL: "https://github.com/LineageOS/android_frameworks_base", Revision: "cccccccccccccccccccccccccccccccccccccccc"}}
	lock := sourceLockfile{SchemaVersion: 1, Projects: []lockedProject{
		{Path: "frameworks/base", Name: "LineageOS/android_frameworks_base", Revision: s.ManifestProjects[0].Revision},
		{Path: "vendor/unexpected", Name: "attacker/unexpected", Revision: "dddddddddddddddddddddddddddddddddddddddd"},
	}}
	if err := verifyManifestProjectLockfile(lock, s, nil); err == nil { t.Fatal("expected unexpected project rejection") }
}

func TestVerifyManifestProjectLockfileRejectsDuplicatePaths(t *testing.T) {
	s := Snapshot{}
	s.ManifestProjects = []manifestProjectLock{{Path: "frameworks/base", Name: "LineageOS/android_frameworks_base", RepositoryURL: "https://github.com/LineageOS/android_frameworks_base", Revision: "cccccccccccccccccccccccccccccccccccccccc"}}
	lock := sourceLockfile{SchemaVersion: 1, Projects: []lockedProject{
		{Path: "frameworks/base", Name: "LineageOS/android_frameworks_base", Revision: s.ManifestProjects[0].Revision},
		{Path: "frameworks/base", Name: "LineageOS/android_frameworks_base", Revision: s.ManifestProjects[0].Revision},
	}}
	if err := verifyManifestProjectLockfile(lock, s, nil); err == nil { t.Fatal("expected duplicate project path rejection") }
}

func TestVerifyManifestProjectLockfileIncludesExplicitExternalSources(t *testing.T) {
	s := Snapshot{}
	s.Device.Codename = "devicecodename"
	s.ManifestProjects = []manifestProjectLock{{Path: "frameworks/base", Name: "LineageOS/android_frameworks_base", RepositoryURL: "https://github.com/LineageOS/android_frameworks_base", Revision: "cccccccccccccccccccccccccccccccccccccccc"}}
	external := []pinnedSource{{Kind: "device", URL: "https://github.com/Example/android_device_example_devicecodename", SHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
	lock := sourceLockfile{SchemaVersion: 1, Projects: []lockedProject{
		{Path: "frameworks/base", Name: "LineageOS/android_frameworks_base", Revision: s.ManifestProjects[0].Revision},
		{Path: "device/example/devicecodename", Name: external[0].URL, Revision: external[0].SHA},
	}}
	if err := verifyManifestProjectLockfile(lock, s, external); err != nil { t.Fatalf("explicit external source rejected: %v", err) }
	if err := verifyManifestProjectLockfile(sourceLockfile{SchemaVersion: 1, Projects: lock.Projects[:1]}, s, external); err == nil { t.Fatal("expected missing external source rejection") }
}

func TestInstallManifestSnapshotSelectsSnapshottedIncludedManifest(t *testing.T) {
	workspace := t.TempDir()
	s := Snapshot{}
	s.Manifest.Path = "snippets/crdroid.xml"
	s.ManifestFiles = []manifestFileSnapshot{
		{Path: "snippets/crdroid.xml", Content: "<manifest><include name=\\"snippets/shared.xml\\"/></manifest>"},
		{Path: "snippets/shared.xml", Content: "<manifest></manifest>"},
	}
	if err := os.MkdirAll(filepath.Join(workspace, ".repo", "manifests"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, ".repo", "manifest.xml"), []byte("old manifest"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := installManifestSnapshot(workspace, s); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(workspace, ".repo", "manifest.xml")
	target, err := os.Readlink(link)
	if err != nil {
		t.Fatal(err)
	}
	if target != filepath.Join("manifests", "snippets", "crdroid.xml") {
		t.Fatalf("unexpected selected manifest link %q", target)
	}
	selected, err := os.ReadFile(link)
	if err != nil || string(selected) != s.ManifestFiles[0].Content {
		t.Fatalf("selected manifest does not match snapshot: %q, %v", selected, err)
	}
	included, err := os.ReadFile(filepath.Join(workspace, ".repo", "manifests", "snippets", "shared.xml"))
	if err != nil || string(included) != s.ManifestFiles[1].Content {
		t.Fatalf("included manifest does not match snapshot: %q, %v", included, err)
	}
}
