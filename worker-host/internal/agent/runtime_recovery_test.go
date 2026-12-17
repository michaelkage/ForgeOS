//go:build linux

package agent

import (
	"os"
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
