//go:build linux

package agent

import (
	"context"
	"io"
	"os"
	"strings"
	"path/filepath"
	"testing"
	"time"
)

func TestRecoveryFailsClosedWhenInstanceMetadataIsMissing(t *testing.T) {
	stateDir := t.TempDir()
	id := "fc-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	instanceDir := filepath.Join(stateDir, id)
	if err := os.Mkdir(instanceDir, 0700); err != nil {
		t.Fatal(err)
	}
	runtime := &LinuxRuntime{cfg: LinuxConfig{StateDir: stateDir}, evidence: map[string]IsolationProfile{}, terminating: map[string]bool{}, verifiedAt: map[string]time.Time{}}
	if err := runtime.Recover(); err == nil {
		t.Fatal("expected recovery to fail when VM metadata is missing")
	}
	if _, err := os.Stat(instanceDir); err != nil {
		t.Fatalf("orphaned state directory was discarded: %v", err)
	}
	if state, err := runtime.Inspect(id); err == nil || state != "unknown" {
		t.Fatalf("expected unknown state with an error, got %q, %v", state, err)
	}
	if err := runtime.Terminate(id); err == nil {
		t.Fatal("expected termination to refuse an instance without metadata")
	}
}

func TestInspectMissingInstanceReportsStopped(t *testing.T) {
	stateDir := t.TempDir()
	runtime := &LinuxRuntime{cfg: LinuxConfig{StateDir: stateDir}, evidence: map[string]IsolationProfile{}, terminating: map[string]bool{}, verifiedAt: map[string]time.Time{}}
	state, err := runtime.Inspect("fc-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	if err != nil || state != "stopped" {
		t.Fatalf("expected absent instance to be stopped, got %q, %v", state, err)
	}
}

func TestExpirySweepPreservesOrphanedStateWithoutMetadata(t *testing.T) {
	stateDir:=t.TempDir()
	id:="fc-cccccccccccccccccccccccccccccccc"
	instanceDir:=filepath.Join(stateDir,id)
	if err:=os.Mkdir(instanceDir,0700);err!=nil{t.Fatal(err)}
	runtime:=&LinuxRuntime{cfg:LinuxConfig{StateDir:stateDir},evidence:map[string]IsolationProfile{},terminating:map[string]bool{},verifiedAt:map[string]time.Time{},hostVerifiedAt:time.Now()}
	if err:=runtime.SweepExpired();err==nil{t.Fatal("expected expiry sweep to fail closed on missing metadata")}
	if _,err:=os.Stat(instanceDir);err!=nil{t.Fatalf("expiry sweep deleted orphaned VM state: %v",err)}
}


func TestWriteMetaAtomicallyPersistsAndRejectsSymlinkTemporaryFile(t *testing.T) {
	stateDir := t.TempDir()
	id := "fc-dddddddddddddddddddddddddddddddd"
	instanceDir := filepath.Join(stateDir, id)
	if err := os.Mkdir(instanceDir, 0700); err != nil {
		t.Fatal(err)
	}
	runtime := &LinuxRuntime{cfg: LinuxConfig{StateDir: stateDir}}
	sentinel := filepath.Join(t.TempDir(), "sentinel")
	if err := os.WriteFile(sentinel, []byte("must remain unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(instanceDir, "runtime.json.tmp")
	if err := os.Symlink(sentinel, tmp); err != nil {
		t.Fatal(err)
	}
	meta := runtimeMeta{ID: id, Phase: "terminating"}
	if err := runtime.writeMeta(meta); err == nil {
		t.Fatal("expected metadata writer to reject a symlink temporary file")
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "must remain unchanged" {
		t.Fatalf("metadata writer modified the symlink target: %q, %v", data, err)
	}
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	if err := runtime.writeMeta(meta); err != nil {
		t.Fatalf("persist runtime metadata: %v", err)
	}
	persisted, err := runtime.readMeta(id)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.ID != id || persisted.Phase != "terminating" {
		t.Fatalf("unexpected persisted metadata: %+v", persisted)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatalf("temporary metadata file remains after atomic replacement: %v", err)
	}
}


func TestMakeMetaFailsClosedOnOrphanedAllocationDirectory(t *testing.T) {
	stateDir := t.TempDir()
	orphanID := "fc-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	if err := os.Mkdir(filepath.Join(stateDir, orphanID), 0700); err != nil {
		t.Fatal(err)
	}
	runtime := &LinuxRuntime{cfg: LinuxConfig{
		StateDir: stateDir,
		ChrootBase: t.TempDir(),
		VMMUIDBase: 30000,
		VMMGIDBase: 30000,
	}}
	_, err := runtime.makeMeta(ProvisionRequest{}, "fc-ffffffffffffffffffffffffffffffff")
	if err == nil {
		t.Fatal("expected allocation to fail when an existing VM directory has no metadata")
	}
}

func TestMakeMetaFailsClosedOnCorruptAllocationMetadata(t *testing.T) {
	stateDir := t.TempDir()
	orphanID := "fc-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	instanceDir := filepath.Join(stateDir, orphanID)
	if err := os.Mkdir(instanceDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(instanceDir, "runtime.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	runtime := &LinuxRuntime{cfg: LinuxConfig{
		StateDir: stateDir,
		ChrootBase: t.TempDir(),
		VMMUIDBase: 30000,
		VMMGIDBase: 30000,
	}}
	_, err := runtime.makeMeta(ProvisionRequest{}, "fc-ffffffffffffffffffffffffffffffff")
	if err == nil {
		t.Fatal("expected allocation to fail when existing VM metadata is corrupt")
	}
}

func TestCopyWithContextCopiesAndHonorsCancellation(t *testing.T) {
	var dst strings.Builder
	want := strings.Repeat("forgeos", 4096)
	n, err := copyWithContext(context.Background(), &dst, strings.NewReader(want))
	if err != nil {
		t.Fatalf("copy source: %v", err)
	}
	if n != int64(len(want)) || dst.String() != want {
		t.Fatalf("copy mismatch: wrote %d bytes", n)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := copyWithContext(ctx, io.Discard, strings.NewReader("must not be copied")); err == nil {
		t.Fatal("expected cancelled copy to fail")
	}
}

func TestMakeMetaRejectsExistingInstanceIdentity(t *testing.T) {
	stateDir := t.TempDir()
	id := "fc-ffffffffffffffffffffffffffffffff"
	instanceDir := filepath.Join(stateDir, id)
	if err := os.Mkdir(instanceDir, 0700); err != nil {
		t.Fatal(err)
	}
	runtime := &LinuxRuntime{cfg: LinuxConfig{
		StateDir: stateDir,
		ChrootBase: t.TempDir(),
		VMMUIDBase: 30000,
		VMMGIDBase: 30000,
	}}
	if _, err := runtime.makeMeta(ProvisionRequest{}, id); err == nil {
		t.Fatal("expected allocation to reject an already existing instance identity")
	}
	if _, err := os.Stat(instanceDir); err != nil {
		t.Fatalf("duplicate allocation modified existing instance state: %v", err)
	}
}

func TestHostIPv4ForwardingMustBePreconfigured(t *testing.T) {
	for _, value := range []string{"0", "0\\n", "", "invalid"} {
		if err := validateHostIPv4Forwarding(value); err == nil {
			t.Fatalf("expected host forwarding value %q to be rejected", value)
		}
	}
	if err := validateHostIPv4Forwarding("1\\n"); err != nil {
		t.Fatalf("expected pre-enabled host forwarding to pass: %v", err)
	}
}
