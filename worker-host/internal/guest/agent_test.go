//go:build linux

package guest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"crypto/sha256"
	"testing"
	"time"
)

func signedEnvelope(t *testing.T,private ed25519.PrivateKey,p BootstrapPayload)[]byte{
	t.Helper()
	raw,err:=canonicalJSON(p);if err!=nil{t.Fatal(err)}
	env:=Envelope{Payload:p,Signature:base64.StdEncoding.EncodeToString(ed25519.Sign(private,raw))}
	b,err:=json.Marshal(env);if err!=nil{t.Fatal(err)}
	return b
}

func validPayload(now time.Time)BootstrapPayload{
	return BootstrapPayload{SchemaVersion:1,WorkerID:"forgeos-worker-01",JobID:"123e4567-e89b-42d3-a456-426614174000",Attempt:2,Architecture:"x86_64",ImageDigest:"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",APIBaseURL:"https://forgeos.example",BootstrapCredential:"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",Nonce:"123e4567-e89b-42d3-a456-426614174001",IssuedAt:now.Add(-time.Second),ExpiresAt:now.Add(2*time.Minute),Resources:struct{CPUCores int `json:"cpuCores"`;MemoryMiB int `json:"memoryMiB"`;DiskGiB int `json:"diskGiB"`;ProcessLimit int `json:"processLimit"`;WallTimeSeconds int `json:"wallTimeSeconds"`}{CPUCores:4,MemoryMiB:8192,DiskGiB:200,ProcessLimit:2048,WallTimeSeconds:3600}}
}

func TestVerifyEnvelopeAcceptsValidSignedBootstrap(t *testing.T){
	pub,priv,err:=ed25519.GenerateKey(rand.Reader);if err!=nil{t.Fatal(err)}
	now:=time.Now().UTC();raw:=signedEnvelope(t,priv,validPayload(now))
	got,err:=VerifyEnvelope(raw,pub,now);if err!=nil{t.Fatal(err)}
	if got.Payload.JobID!="123e4567-e89b-42d3-a456-426614174000"||got.API.Host!="forgeos.example"{t.Fatalf("unexpected verified bootstrap: %#v",got)}
}

func TestVerifyEnvelopeRejectsTampering(t *testing.T){
	pub,priv,_:=ed25519.GenerateKey(rand.Reader);now:=time.Now().UTC();p:=validPayload(now)
	raw:=signedEnvelope(t,priv,p)
	var env Envelope
	if err:=json.Unmarshal(raw,&env);err!=nil{t.Fatal(err)}
	env.Payload.BootstrapCredential="BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	tampered,err:=json.Marshal(env);if err!=nil{t.Fatal(err)}
	if _,err:=VerifyEnvelope(tampered,pub,now);err==nil{t.Fatal("expected invalid signature")}
}

func TestVerifyEnvelopeRejectsExpiredAndNonHTTPSPayloads(t *testing.T){
	pub,priv,_:=ed25519.GenerateKey(rand.Reader);now:=time.Now().UTC()
	expired:=validPayload(now);expired.ExpiresAt=now.Add(-time.Second)
	if _,err:=VerifyEnvelope(signedEnvelope(t,priv,expired),pub,now);err==nil{t.Fatal("expected expired bootstrap rejection")}
	invalid:=validPayload(now);invalid.APIBaseURL="http://forgeos.example"
	if _,err:=VerifyEnvelope(signedEnvelope(t,priv,invalid),pub,now);err==nil{t.Fatal("expected non-HTTPS endpoint rejection")}
}

func TestCanonicalSnapshotMatchesPlatformJSONSerialization(t *testing.T) {
	raw := json.RawMessage(`{"manifest":{"content":"<manifest/>"},"configuration":{"name":"café"}}`)
	canonical, err := canonicalRaw(raw)
	if err != nil { t.Fatal(err) }
	want := `{"configuration":{"name":"café"},"manifest":{"content":"<manifest/>"}}`
	if string(canonical) != want { t.Fatalf("canonical snapshot mismatch:\n got %s\nwant %s", canonical, want) }
	sum := sha256.Sum256(canonical)
	if got := hex.EncodeToString(sum[:]); got != "05882b44cbcc2aaaaac118d49bbca82e7c3c1d08b400e971b2f4e35dbc0002a8" {
		t.Fatalf("platform snapshot digest mismatch: %s", got)
	}
	if !snapshotDigestRE.MatchString(hex.EncodeToString(sum[:])) || snapshotDigestRE.MatchString("sha256:"+hex.EncodeToString(sum[:])) {
		t.Fatal("snapshot digest must use the platform's bare 64-character hex representation")
	}
}
