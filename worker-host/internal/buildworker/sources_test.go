package buildworker

import (
	"strings"
	"os"
	"bytes"
	"path/filepath"
	"testing"
)


func TestVerifyStagedSourceTreeDetectsOverlayMutation(t *testing.T) {
	workspace := t.TempDir()
	repository := filepath.Join(workspace, ".forgeos-sources", "000")
	staged := filepath.Join(workspace, "device", "google", "coral")
	if err := os.MkdirAll(repository, 0700); err != nil { t.Fatal(err) }
	if err := os.MkdirAll(staged, 0700); err != nil { t.Fatal(err) }
	pinned := []byte("pinned device configuration")
	if err := os.WriteFile(filepath.Join(repository, "AndroidProducts.mk"), pinned, 0600); err != nil { t.Fatal(err) }
	if err := copySourceTree(repository, staged); err != nil { t.Fatal(err) }
	source := pinnedSource{Kind: "device", URL: "https://github.com/LineageOS/android_device_google_coral", SHA: strings.Repeat("a", 40)}
	if err := verifyStagedSourceTree(workspace, 0, source, "device/google/coral"); err != nil { t.Fatalf("unchanged overlay rejected: %v", err) }
	if err := os.WriteFile(filepath.Join(staged, "AndroidProducts.mk"), []byte("modified during build"), 0600); err != nil { t.Fatal(err) }
	if err := verifyStagedSourceTree(workspace, 0, source, "device/google/coral"); err == nil { t.Fatal("expected modified staged overlay to be rejected") }
}

func TestDigestSourceTreeRejectsSymlinks(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "escape")); err != nil { t.Skipf("symlinks unavailable: %v", err) }
	if _, err := digestSourceTree(root); err == nil { t.Fatal("expected symlink rejection") }
}

func TestSourceDestinationMapsVerifiedSourceKinds(t *testing.T){
	tests:=[]struct{kind,url,codename,want string}{
		{"device","https://github.com/LineageOS/android_device_google_coral","coral","device/google/coral"},
		{"kernel","https://github.com/LineageOS/android_kernel_xiaomi_sm8250","sweet","kernel/xiaomi/sm8250"},
		{"vendor","https://github.com/TheMuppets/proprietary_vendor_xiaomi","sweet","vendor/xiaomi"},
	}
	for _,tt:=range tests{got,err:=sourceDestination(pinnedSource{Kind:tt.kind,URL:tt.url},tt.codename);if err!=nil{t.Fatal(err)};if filepath.ToSlash(got)!=tt.want{t.Fatalf("%s: expected %s, got %s",tt.kind,tt.want,got)}}
}
func TestSourceDestinationRejectsMismatchedDeviceCodename(t *testing.T){
	_,err:=sourceDestination(pinnedSource{Kind:"device",URL:"https://github.com/LineageOS/android_device_google_coral"},"oriole")
	if err==nil{t.Fatal("expected device codename mismatch")}
}
func TestCopySourceTreeRejectsSymlinks(t *testing.T){
	root:=t.TempDir();destination:=filepath.Join(t.TempDir(),"copy")
	if err:=os.WriteFile(filepath.Join(root,"file.txt"),[]byte("ok"),0600);err!=nil{t.Fatal(err)}
	if err:=os.Symlink("/etc/passwd",filepath.Join(root,"escape"));err!=nil{t.Skipf("symlinks unavailable: %v",err)}
	if err:=copySourceTree(root,destination);err==nil{t.Fatal("expected symbolic link rejection")}
}
