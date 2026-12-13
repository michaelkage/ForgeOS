//go:build linux

package agent

import (
	"bytes"
	"bufio"
	"crypto/rand"
	"crypto/ed25519"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"net/netip"
	"os/user"
	"regexp"
	"runtime"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type LinuxConfig struct {
	WorkerID string `json:"workerId"`
	Scheduler *SchedulerConfig `json:"scheduler,omitempty"`
	StateDir string `json:"stateDir"`
	ChrootBase string `json:"chrootBase"`
	CgroupParent string `json:"cgroupParent"`
	JailerPath string `json:"jailerPath"`
	FirecrackerPath string `json:"firecrackerPath"`
	KernelPaths map[string]string `json:"kernelPaths"`
	ImagePaths map[string]string `json:"imagePaths"`
	EgressPolicies map[string][]string `json:"egressPolicies"`
	DNSResolvers []string `json:"dnsResolvers"`
	VMMUIDBase int `json:"vmmUidBase"`
	VMMGIDBase int `json:"vmmGidBase"`
	IOBytesPerSecond int64 `json:"ioBytesPerSecond"`
	VsockPort uint32 `json:"vsockPort"`
	BootstrapAPIBaseURL string `json:"bootstrapApiBaseUrl"`
	SigningKey ed25519.PrivateKey `json:"-"`
}

type LinuxRuntime struct {
	cfg LinuxConfig
	mu sync.Mutex
	evidence map[string]IsolationProfile
	terminating map[string]bool
	verifiedAt map[string]time.Time
	hostVerifiedAt time.Time
}

type runtimeMeta struct {
	Resources Resources `json:"resources"`
	EgressPolicyID string `json:"egressPolicyId"`
	EgressCIDRs []string `json:"egressCidrs"`
	JobID string `json:"jobId"`
	Attempt int `json:"attempt"`
	WorkerID string `json:"workerId"`
	Architecture string `json:"architecture"`
	ROMBase string `json:"romBase"`
	ImageDigest string `json:"imageDigest"`
	BootstrapCredentialDigest string `json:"bootstrapCredentialDigest"`
	ID string `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	Deadline time.Time `json:"deadline"`
	UID int `json:"uid"`
	GID int `json:"gid"`
	Tap string `json:"tap"`
	GuestIP string `json:"guestIp"`
	GatewayIP string `json:"gatewayIp"`
	NetworkCIDR string `json:"networkCidr"`
	NetNS string `json:"netns"`
	HostVeth string `json:"hostVeth"`
	GuestVeth string `json:"guestVeth"`
	HostVethIP string `json:"hostVethIp"`
	GuestVethIP string `json:"guestVethIp"`
	Mapper string `json:"mapper"`
	PolicyTable string `json:"policyTable"`
	NATTable string `json:"natTable"`
	CgroupPath string `json:"cgroupPath"`
	JailDir string `json:"jailDir"`
	RootDir string `json:"rootDir"`
	DiskPath string `json:"diskPath"`
	Mounted bool `json:"mounted"`
	Opened bool `json:"opened"`
	FirecrackerPID int `json:"firecrackerPid"`
	Phase string `json:"phase"`
}

func NewLinuxRuntime(cfg LinuxConfig) (*LinuxRuntime,error) {
	if cfg.StateDir==""||cfg.ChrootBase==""||cfg.CgroupParent==""||cfg.JailerPath==""||cfg.FirecrackerPath=="" { return nil,errors.New("Linux runtime paths are required") }
	if !regexp.MustCompile("^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$").MatchString(cfg.CgroupParent)||strings.Contains(cfg.CgroupParent,".."){return nil,errors.New("cgroup parent must be a safe relative path")}
	if cfg.VMMUIDBase+2000>60000||cfg.VMMGIDBase+2000>60000{return nil,errors.New("VMM identity pool exceeds the reserved system range")}
	if !workerPattern.MatchString(cfg.WorkerID){return nil,errors.New("a stable worker ID is required")}
	if cfg.VMMUIDBase<10000||cfg.VMMUIDBase>60000||cfg.VMMGIDBase<10000||cfg.VMMGIDBase>60000||cfg.IOBytesPerSecond<1_048_576 { return nil,errors.New("VMM identities and disk I/O limit are unsafe") }
	if cfg.VsockPort==0 { cfg.VsockPort=4050 }
	if cfg.BootstrapAPIBaseURL=="" { return nil,errors.New("bootstrap API base URL is required") }; apiURL,apiErr:=url.Parse(cfg.BootstrapAPIBaseURL); if apiErr!=nil||apiURL.Scheme!="https"||apiURL.Host==""||apiURL.User!=nil||(apiURL.Path!=""&&apiURL.Path!="/")||apiURL.RawQuery!=""||apiURL.Fragment!="" { return nil,errors.New("bootstrap API base URL must be a credential-free HTTPS origin") }; if len(cfg.SigningKey)!=ed25519.PrivateKeySize{return nil,errors.New("Ed25519 signing key is required")}
	for arch,path:=range cfg.KernelPaths { if (arch!="x86_64"&&arch!="arm64")||!filepath.IsAbs(path){return nil,errors.New("invalid kernel path mapping")} }
	for digest,path:=range cfg.ImagePaths { if !digestPattern.MatchString(digest)||!filepath.IsAbs(path){return nil,errors.New("invalid image digest mapping")} }
	for id,cidrs:=range cfg.EgressPolicies {
		if !workerPattern.MatchString(id)||len(cidrs)==0 {return nil,errors.New("egress policies must have a stable ID and non-empty CIDR allowlist")}
		for _,raw:=range cidrs { if e:=validateEgressCIDR(raw);e!=nil{return nil,fmt.Errorf("egress policy %s: %w",id,e)} }
	}
	for _,raw:=range cfg.DNSResolvers { a,e:=netip.ParseAddr(raw);if e!=nil||!a.Is4()||!a.IsGlobalUnicast()||a.IsPrivate()||a.IsLinkLocalUnicast()||isForbiddenEgress(netip.PrefixFrom(a,32)){return nil,errors.New("DNS resolver must be a public unicast IPv4 address")} }
	if len(cfg.DNSResolvers)==0{return nil,errors.New("at least one explicitly allowlisted public DNS resolver is required")}
	if err:=os.MkdirAll(cfg.StateDir,0700);err!=nil{return nil,err};if err:=os.MkdirAll(cfg.ChrootBase,0700);err!=nil{return nil,err}
	for _,p:=range []string{cfg.StateDir,cfg.ChrootBase}{if e:=verifyRootPath(p);e!=nil{return nil,fmt.Errorf("unsafe runtime directory %s: %w",p,e)};st,e:=os.Lstat(p);if e!=nil{return nil,e};if st.Mode().Perm()&0077!=0{return nil,fmt.Errorf("runtime directory %s must be mode 0700",p)}}
	return &LinuxRuntime{cfg:cfg,evidence:map[string]IsolationProfile{},terminating:map[string]bool{},verifiedAt:map[string]time.Time{}},nil
}

func validateEgressCIDR(raw string)error{p,err:=netip.ParsePrefix(raw);if err!=nil||!p.Addr().Is4()||p!=p.Masked()||isForbiddenEgress(p){return errors.New("egress CIDR must be public IPv4 and must not include private, reserved, or metadata ranges")};return nil}

func isForbiddenEgress(p netip.Prefix) bool {
	blocked:=[]netip.Prefix{}
	for _,s:=range []string{"0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.0.0.0/24","192.0.2.0/24","192.168.0.0/16","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/4","240.0.0.0/4","::/128","::1/128","fc00::/7","fe80::/10","ff00::/8"} { blocked=append(blocked,netip.MustParsePrefix(s)) }
	for _,b:=range blocked { if p.Addr().Is4()==b.Addr().Is4()&&(p.Contains(b.Addr())||b.Contains(p.Addr())) { return true } }
	return false
}

func (r *LinuxRuntime) Provision(req ProvisionRequest,id string) error {
	r.mu.Lock();defer r.mu.Unlock()
	if !instancePattern.MatchString(id){return errors.New("invalid instance ID")}
	if err:=validateRequest(req);err!=nil{return err}
	if err:=r.verifyResourceCapacity(req.Resources);err!=nil{return err}
	if err:=r.preflight();err!=nil{return err}
	if err:=regularRootOwned(r.cfg.JailerPath);err!=nil{return fmt.Errorf("jailer binary rejected: %w",err)}
	if err:=regularRootOwned(r.cfg.FirecrackerPath);err!=nil{return fmt.Errorf("Firecracker binary rejected: %w",err)}
	kernel:=r.cfg.KernelPaths[req.Architecture];baseImage:=r.cfg.ImagePaths[req.ImageDigest];cidrs,ok:=r.cfg.EgressPolicies[req.EgressPolicyID]
	if kernel==""||baseImage==""||!ok{return errors.New("architecture, immutable image digest, or egress policy is not allowlisted")}
	if err:=verifyImageDigest(baseImage,req.ImageDigest);err!=nil{return err}
	if err:=regularRootOwned(kernel);err!=nil{return fmt.Errorf("kernel image rejected: %w",err)}
	if err:=regularRootOwned(baseImage);err!=nil{return fmt.Errorf("root filesystem image rejected: %w",err)}
	meta,err:=r.makeMeta(req,id);if err!=nil{return err}
	meta.Phase="provisioning"
	rollback:=func(cause error)error{meta.Phase="terminating";r.terminating[id]=true;_ = r.writeMeta(meta);cleanupErr:=r.cleanup(meta);return errors.Join(cause,cleanupErr)}
	meta.Resources=req.Resources;meta.EgressPolicyID=req.EgressPolicyID
	if err:=os.MkdirAll(filepath.Join(r.cfg.StateDir,id),0700);err!=nil{return err}
	if err:=r.writeMeta(meta);err!=nil{_ = os.RemoveAll(filepath.Join(r.cfg.StateDir,id));return err}
	if err:=r.createEncryptedDisk(meta,req.Resources.DiskGiB,baseImage);err!=nil{return rollback(err)}
	if err:=r.createCgroup(meta,req.Resources);err!=nil{return rollback(err)}
	if err:=r.setupNetwork(meta,cidrs);err!=nil{return rollback(err)}
	if err:=r.launchFirecracker(meta,req,kernel);err!=nil{return rollback(err)}
	pid,err:=r.findFirecrackerPID(meta);if err!=nil{return rollback(err)};meta.FirecrackerPID=pid;if err:=r.writeMeta(meta);err!=nil{return rollback(err)}
	if !req.DeferBootstrap {
		if err:=r.sendBootstrap(meta,req);err!=nil{return rollback(err)}
	}
	if req.DeferBootstrap { meta.Phase="prepared" } else { meta.Phase="running" }
	if err:=r.writeMeta(meta);err!=nil{return rollback(err)}
	profile:=IsolationProfile{
		FirecrackerMicroVM:true,DedicatedKernel:true,Jailer:true,NonRootVMM:true,NoHostMounts:true,
		NoContainerSocket:true,NoHostPIDNamespace:true,EncryptedEphemeralDisk:true,HardCPULimit:true,
		HardMemoryLimit:true,HardDiskLimit:true,HardProcessLimit:true,WallTimeLimit:true,EgressFiltering:true,
		MetadataBlocked:true,DestroyAfterJob:true,EgressPolicyID:req.EgressPolicyID,Resources:req.Resources,
	}
	if !req.DeferBootstrap { r.evidence[id]=profile }
	return nil
}

func (r *LinuxRuntime) Bootstrap(id,credential string)error{
	r.mu.Lock();defer r.mu.Unlock()
	if !instancePattern.MatchString(id)||!bootstrapCredentialPattern.MatchString(credential){return errors.New("invalid VM bootstrap identity or credential")}
	meta,err:=r.readMeta(id);if err!=nil{return err}
	credentialSum:=sha256.Sum256([]byte(credential))
	credentialDigest:=hex.EncodeToString(credentialSum[:])
	if meta.Phase=="running" {
		if subtle.ConstantTimeCompare([]byte(meta.BootstrapCredentialDigest),[]byte(credentialDigest))==1{return nil}
		return errors.New("VM was already bootstrapped with a different credential")
	}
	if meta.Phase!="prepared" { return errors.New("VM is not prepared for guest bootstrap") }
	req:=ProvisionRequest{JobID:meta.JobID,Attempt:meta.Attempt,WorkerID:meta.WorkerID,Architecture:meta.Architecture,ROMBase:meta.ROMBase,ImageDigest:meta.ImageDigest,Resources:meta.Resources,EgressPolicyID:meta.EgressPolicyID,BootstrapCredential:credential}
	if err:=r.sendBootstrap(meta,req);err!=nil{return err}
	meta.BootstrapCredentialDigest=credentialDigest
	meta.Phase="running"
	if err:=r.writeMeta(meta);err!=nil{return err}
	return nil
}

func (r *LinuxRuntime) Evidence(id string)(IsolationProfile,error){
	r.mu.Lock();defer r.mu.Unlock()
	m,err:=r.readMeta(id);if err!=nil||m.Phase!="running"{return IsolationProfile{},errors.New("isolation evidence is unavailable")};if err:=verifyHostHardening();err!=nil{return IsolationProfile{},err};if err:=r.verifyNetworkPools();err!=nil{return IsolationProfile{},err};r.hostVerifiedAt=time.Now();if err:=r.verifyFirecrackerInCgroup(m);err!=nil{return IsolationProfile{},err};if err:=r.verifyCgroupLimits(m);err!=nil{return IsolationProfile{},err};if err:=r.verifyNetworkIsolation(m);err!=nil{return IsolationProfile{},err};if err:=r.moveKvmPitThreads();err!=nil{return IsolationProfile{},err};r.verifiedAt[id]=time.Now();if p,ok:=r.evidence[id];ok{return p,nil};return IsolationProfile{FirecrackerMicroVM:true,DedicatedKernel:true,Jailer:true,NonRootVMM:true,NoHostMounts:true,NoContainerSocket:true,NoHostPIDNamespace:true,EncryptedEphemeralDisk:true,HardCPULimit:true,HardMemoryLimit:true,HardDiskLimit:true,HardProcessLimit:true,WallTimeLimit:true,EgressFiltering:true,MetadataBlocked:true,DestroyAfterJob:true,EgressPolicyID:m.EgressPolicyID,Resources:m.Resources},nil
}

func (r *LinuxRuntime) Inspect(id string)(string,error){
	r.mu.Lock();defer r.mu.Unlock()
	meta,err:=r.readMeta(id);if err!=nil { if os.IsNotExist(err){return "stopped",nil};return "unknown",err }
	if meta.Phase!="running"||r.terminating[id]{return "unknown",nil}
	if time.Now().After(meta.Deadline){meta.Phase="terminating";r.terminating[id]=true;_ = r.writeMeta(meta);if err:=r.cleanup(meta);err!=nil{return "unknown",err};return "stopped",nil}
	procs,err:=os.ReadFile(filepath.Join(meta.CgroupPath,"cgroup.procs"));if err!=nil{return "unknown",err}
	if len(bytes.TrimSpace(procs))==0{meta.Phase="terminating";r.terminating[id]=true;_ = r.writeMeta(meta);if err:=r.cleanup(meta);err!=nil{return "unknown",err};return "stopped",nil}
	state,err:=r.firecrackerState(meta);if err!=nil{return "unknown",nil}
	if state=="Running"{return "running",nil}
	meta.Phase="terminating";r.terminating[id]=true;_ = r.writeMeta(meta);if err:=r.cleanup(meta);err!=nil{return "unknown",err};return "stopped",nil
}

func (r *LinuxRuntime) Terminate(id string)error{
	r.mu.Lock();defer r.mu.Unlock()
	meta,err:=r.readMeta(id);if err!=nil {if os.IsNotExist(err){return nil};return err}
	meta.Phase="terminating";r.terminating[id]=true;if err:=r.writeMeta(meta);err!=nil{return errors.Join(err,r.cleanup(meta))}
	if err:=r.cleanup(meta);err!=nil{return err}
	return nil
}

func (r *LinuxRuntime) verifyResourceCapacity(res Resources)error{
	if res.CPUCores>runtime.NumCPU(){return fmt.Errorf("requested %d vCPUs exceed the host's %d available CPUs",res.CPUCores,runtime.NumCPU())}
	var info syscall.Sysinfo_t;if err:=syscall.Sysinfo(&info);err!=nil{return err}
	total:=uint64(info.Totalram)*uint64(info.Unit);reserve:=total/10;if reserve<1024*1024*1024{reserve=1024*1024*1024}
	available:=uint64(info.Freeram)*uint64(info.Unit);if meminfo,err:=os.ReadFile("/proc/meminfo");err==nil{for _,line:=range strings.Split(string(meminfo),"\n"){if strings.HasPrefix(line,"MemAvailable:"){fields:=strings.Fields(line);if len(fields)>=2{if kb,e:=strconv.ParseUint(fields[1],10,64);e==nil{available=kb*1024}};break}}}
	required:=uint64(res.MemoryMiB+512)*1024*1024
	if total<=reserve||available<required+reserve{return errors.New("currently available host memory cannot safely satisfy the VM memory limit and host reserve")}
	var fs syscall.Statfs_t;if err:=syscall.Statfs(r.cfg.StateDir,&fs);err!=nil{return err}
	availableDiskBytes:=uint64(fs.Bavail)*uint64(fs.Bsize);disk:=uint64(res.DiskGiB)*1024*1024*1024
	if availableDiskBytes<disk{return errors.New("host filesystem does not have enough unallocated space for the fully reserved encrypted VM disk")}
	return nil
}

func (r *LinuxRuntime) preflight()error{
	if os.Geteuid()!=0{return errors.New("host agent must run as root")}
	if _,err:=os.Stat("/dev/kvm");err!=nil{return errors.New("KVM device is unavailable")}
	for _,p:=range []string{r.cfg.StateDir,r.cfg.ChrootBase}{if err:=os.MkdirAll(p,0700);err!=nil{return err};st,e:=os.Lstat(p);if e!=nil{return e};sys,ok:=st.Sys().(*syscall.Stat_t);if !ok||sys.Uid!=0||st.Mode().Perm()&0022!=0{return fmt.Errorf("runtime directory %s must be root-owned and not group/world writable",p)}}
	var fs syscall.Statfs_t
	if err:=syscall.Statfs("/sys/fs/cgroup",&fs);err!=nil{return err}
	if uint64(fs.Type)!=0x63677270{return errors.New("cgroup v2 is required")}
	if err:=verifyHostHardening();err!=nil{return err}
	if err:=os.MkdirAll("/run/netns",0755);err!=nil{return err};if err:=verifyRootPath("/run/netns");err!=nil{return err};if err:=r.verifyNetworkPools();err!=nil{return err}
	if err:=r.ensureDelegatedCgroupParent();err!=nil{return err}
	for _,p:=range []string{r.cfg.JailerPath,r.cfg.FirecrackerPath,"/usr/sbin/cryptsetup","/usr/bin/fallocate","/usr/sbin/mkfs.ext4","/usr/bin/mount","/usr/bin/umount","/usr/sbin/ip","/usr/sbin/nft","/usr/bin/setfacl","/usr/bin/getfacl"}{if _,err:=os.Stat(p);err!=nil{return fmt.Errorf("required host executable %s unavailable",p)}}
	return nil
}

func currentHostCgroupPath()(string,error){
	b,err:=os.ReadFile("/proc/self/cgroup");if err!=nil{return "",err}
	for _,line:=range strings.Split(string(b),"\n"){if strings.HasPrefix(line,"0::"){rel:=strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line,"0::")),"/");return filepath.Join("/sys/fs/cgroup",rel),nil}}
	return "",errors.New("host agent is not attached to the unified cgroup v2 hierarchy")
}
func (r *LinuxRuntime) ensureDelegatedCgroupParent()error{
	parentRel:=filepath.Dir(r.cfg.CgroupParent)
	if parentRel=="."||parentRel==".."||strings.HasPrefix(parentRel,"../")||filepath.IsAbs(parentRel){return errors.New("cgroup parent must be a child of the host-agent service cgroup")}
	serviceRoot:=filepath.Join("/sys/fs/cgroup",parentRel)
	if err:=verifyRootPath(serviceRoot);err!=nil{return fmt.Errorf("unsafe host-agent service cgroup: %w",err)}
	current,err:=currentHostCgroupPath();if err!=nil{return err}
	control:=filepath.Join(serviceRoot,"forgeos-control")
	if current!=serviceRoot&&current!=control{return errors.New("host agent must run directly in its delegated service cgroup or its forgeos-control child")}
	subtreePath:=filepath.Join(serviceRoot,"cgroup.subtree_control")
	subtree,err:=os.ReadFile(subtreePath);if err!=nil{return err}
	enabled:=true
	for _,controller:=range []string{"cpu","memory","pids","io"}{if !strings.Contains(" "+string(subtree)+" "," "+controller+" "){enabled=false}}
	if !enabled{
		if current==serviceRoot{
			if err:=os.MkdirAll(control,0750);err!=nil{return err}
			if err:=os.WriteFile(filepath.Join(control,"cgroup.procs"),[]byte(strconv.Itoa(os.Getpid())),0640);err!=nil{return fmt.Errorf("move host agent into delegated control cgroup: %w",err)}
		}
		if err:=os.WriteFile(subtreePath,[]byte("+cpu +memory +pids +io"),0640);err!=nil{return fmt.Errorf("enable delegated host cgroup controllers: %w",err)}
	}else if current==serviceRoot{
		return errors.New("host agent cannot remain in the cgroup parent while domain controllers are enabled")
	}
	instanceParent:=filepath.Join("/sys/fs/cgroup",r.cfg.CgroupParent)
	if err:=os.MkdirAll(instanceParent,0750);err!=nil{return err}
	if err:=verifyRootPath(instanceParent);err!=nil{return fmt.Errorf("unsafe VM cgroup parent: %w",err)}
	controllers,err:=os.ReadFile(filepath.Join(instanceParent,"cgroup.controllers"));if err!=nil{return err}
	for _,controller:=range []string{"cpu","memory","pids","io"}{if !strings.Contains(" "+string(controllers)+" "," "+controller+" "){return fmt.Errorf("delegated cgroup controller %s is unavailable",controller)}}
	procs,err:=os.ReadFile(filepath.Join(instanceParent,"cgroup.procs"));if err!=nil{return err};if len(bytes.TrimSpace(procs))!=0{return errors.New("VM cgroup parent must not contain processes")}
	return nil
}

func verifyRootPath(path string)error{
	if !filepath.IsAbs(path){return errors.New("path must be absolute")}
	clean:=filepath.Clean(path);current:=string(os.PathSeparator)
	parts:=strings.Split(strings.TrimPrefix(clean,string(os.PathSeparator)),string(os.PathSeparator))
	for _,part:=range parts{if part==""{continue};current=filepath.Join(current,part);st,err:=os.Lstat(current);if err!=nil{return err};if st.Mode()&os.ModeSymlink!=0||!st.IsDir(){return fmt.Errorf("%s is not a real directory",current)};sys,ok:=st.Sys().(*syscall.Stat_t);if !ok||sys.Uid!=0{return fmt.Errorf("%s is not owned by root",current)};if st.Mode().Perm()&0022!=0{return fmt.Errorf("%s is writable by group or others",current)}}
	return nil
}

func regularRootOwned(path string)error{
	if err:=verifyRootPath(filepath.Dir(path));err!=nil{return err};st,err:=os.Lstat(path);if err!=nil{return err};if !st.Mode().IsRegular()||st.Mode()&os.ModeSymlink!=0{return errors.New("must be a regular non-symlink file")}
	if sys,ok:=st.Sys().(*syscall.Stat_t);!ok||sys.Uid!=0{return errors.New("must be owned by root")}
	if st.Mode().Perm()&0022!=0{return errors.New("must not be group/world writable")}
	return nil
}

func (r *LinuxRuntime) makeMeta(req ProvisionRequest,id string)(runtimeMeta,error){
	sum:=sha256.Sum256([]byte(id))
	usedUID:=map[int]bool{};usedNet:=map[string]bool{}
	entries,_:=os.ReadDir(r.cfg.StateDir)
	for _,entry:=range entries{if !entry.IsDir(){continue};b,e:=os.ReadFile(filepath.Join(r.cfg.StateDir,entry.Name(),"runtime.json"));if e!=nil{continue};var old runtimeMeta;if json.Unmarshal(b,&old)==nil{usedUID[old.UID]=true;usedNet[old.NetworkCIDR]=true}}
	slot:=int(sum[0])<<8|int(sum[1]);slot%=2000;uid,gid:=0,0
	for n:=0;n<2000;n++{candidate:=(slot+n)%2000;u:=r.cfg.VMMUIDBase+candidate;if usedUID[u]{continue};g:=r.cfg.VMMGIDBase+candidate;if _,e:=user.LookupId(strconv.Itoa(u));e==nil{continue};if _,e:=user.LookupGroupId(strconv.Itoa(g));e==nil{continue};uid=u;gid=g;break}
	if uid==0||gid==0{return runtimeMeta{},errors.New("no free per-VM VMM identity remains")}
	netSlot:=int(sum[2])<<8|int(sum[3]);netSlot%=16000
	var gateway,guest,hostVethIP,guestVethIP netip.Addr
	var network netip.Prefix
	found:=false
	for n:=0;n<16000;n++{idx:=(netSlot+n)%16000;base:=uint32(0x0afd0000)+uint32(idx*4);g:=netip.AddrFrom4([4]byte{byte(base>>24),byte(base>>16),byte(base>>8),byte(base)});p:=netip.PrefixFrom(g,30).Masked();if usedNet[p.String()]{continue};gateway=g.Next();guest=gateway.Next();network=p
		vbase:=uint32(0x0afc0000)+uint32(idx*4);vnet:=netip.AddrFrom4([4]byte{byte(vbase>>24),byte(vbase>>16),byte(vbase>>8),byte(vbase)});hostVethIP=vnet.Next();guestVethIP=hostVethIP.Next();found=true;break}
	if !found{return runtimeMeta{},errors.New("no free per-VM network range remains")}
	short:=hex.EncodeToString(sum[:6]);jailDir:=filepath.Join(r.cfg.ChrootBase,"firecracker",id)
	return runtimeMeta{ID:id,JobID:req.JobID,Attempt:req.Attempt,WorkerID:req.WorkerID,Architecture:req.Architecture,ROMBase:req.ROMBase,ImageDigest:req.ImageDigest,CreatedAt:time.Now().UTC(),Deadline:time.Now().Add(time.Duration(req.Resources.WallTimeSeconds)*time.Second).UTC(),UID:uid,GID:gid,Tap:"ft"+short[:11],GuestIP:guest.String(),GatewayIP:gateway.String(),NetworkCIDR:network.String(),NetNS:"fn"+short[:11],HostVeth:"fh"+short[:11],GuestVeth:"fv"+short[:11],HostVethIP:hostVethIP.String(),GuestVethIP:guestVethIP.String(),Mapper:"fg"+short,PolicyTable:"forgeos_"+short,NATTable:"forgeos_nat_"+short,CgroupPath:filepath.Join("/sys/fs/cgroup",r.cfg.CgroupParent,id),JailDir:jailDir,RootDir:filepath.Join(jailDir,"root"),DiskPath:filepath.Join(r.cfg.StateDir,id,"ephemeral.luks"),Resources:req.Resources,EgressPolicyID:req.EgressPolicyID,EgressCIDRs:append([]string(nil),r.cfg.EgressPolicies[req.EgressPolicyID]...)},nil
}

func (r *LinuxRuntime) createCgroup(m runtimeMeta,res Resources)error{
	parent:=filepath.Join("/sys/fs/cgroup",r.cfg.CgroupParent)
	if err:=os.MkdirAll(parent,0750);err!=nil{return err}
	if err:=os.WriteFile(filepath.Join(parent,"cgroup.subtree_control"),[]byte("+cpu +memory +pids +io"),0640);err!=nil{return fmt.Errorf("enable cgroup v2 controllers: %w",err)}
	if err:=os.Mkdir(m.CgroupPath,0750);err!=nil{return err}
	quota:=res.CPUCores*100000
	values:=map[string]string{"memory.max":strconv.FormatInt(int64(res.MemoryMiB+512)*1024*1024,10),"memory.swap.max":"0","memory.oom.group":"1","pids.max":strconv.Itoa(res.ProcessLimit),"cpu.max":fmt.Sprintf("%d 100000",quota)}
	st,e:=os.Stat(filepath.Join("/dev/mapper",m.Mapper));if e!=nil{return e};sys,ok:=st.Sys().(*syscall.Stat_t);if !ok{return errors.New("cannot identify encrypted VM block device")}
	dev:=uint64(sys.Rdev);major:=unixMajor(dev);minor:=unixMinor(dev);if _,e:=os.Stat(fmt.Sprintf("/sys/dev/block/%d:%d",major,minor));e!=nil{return errors.New("encrypted VM block device is not registered in sysfs")}
	values["io.max"]=fmt.Sprintf("%d:%d rbps=%d wbps=%d riops=1000 wiops=1000",major,minor,r.cfg.IOBytesPerSecond,r.cfg.IOBytesPerSecond)
	for name,value:=range values{if err:=os.WriteFile(filepath.Join(m.CgroupPath,name),[]byte(value),0640);err!=nil{return fmt.Errorf("apply cgroup %s: %w",name,err)}}
	return nil
}

func (r *LinuxRuntime) createEncryptedDisk(m runtimeMeta,diskGiB int,baseImage string)error{
	f,err:=os.OpenFile(m.DiskPath,os.O_CREATE|os.O_EXCL|os.O_RDWR,0600);if err!=nil{return err}
	if err=f.Truncate(int64(diskGiB)*1024*1024*1024);err!=nil{_ = f.Close();return err};_ = f.Close();if err:=run(context.Background(),"/usr/bin/fallocate","-l",strconv.FormatInt(int64(diskGiB)*1024*1024*1024,10),m.DiskPath);err!=nil{return fmt.Errorf("reserve physical encrypted disk capacity: %w",err)}
	key:=make([]byte,64);if _,err:=rand.Read(key);err!=nil{return err};defer func(){for i:=range key{key[i]=0}}()
	if err:=runInput(context.Background(),"/usr/sbin/cryptsetup",key,"luksFormat","--batch-mode","--type","luks2","--key-file","-",m.DiskPath);err!=nil{return fmt.Errorf("encrypt ephemeral disk: %w",err)}
	if err:=runInput(context.Background(),"/usr/sbin/cryptsetup",key,"open","--key-file","-",m.DiskPath,m.Mapper);err!=nil{return err}
	m.Opened=true
	device:=filepath.Join("/dev/mapper",m.Mapper)
	if err:=run(context.Background(),"/usr/sbin/mkfs.ext4","-F","-m","0",device);err!=nil{return err}
	if err:=os.MkdirAll(m.JailDir,0700);err!=nil{return err}
	if err:=run(context.Background(),"/usr/bin/mount",device,m.JailDir);err!=nil{return err}
	m.Mounted=true
	root:=filepath.Join(m.JailDir,"root")
	for _,p:=range []string{root,filepath.Join(root,"boot"),filepath.Join(root,"run"),filepath.Join(root,"var"),filepath.Join(root,"var/lib"),filepath.Join(root,"var/lib/forgeos")}{if err:=os.MkdirAll(p,0750);err!=nil{return err};if err:=os.Chown(p,m.UID,m.GID);err!=nil{return err}}
	target:=filepath.Join(root,"var/lib/forgeos/rootfs.ext4")
	src,err:=os.Open(baseImage);if err!=nil{return err};defer src.Close()
	dst,err:=os.OpenFile(target,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);if err!=nil{return err}
	written,copyErr:=io.Copy(dst,src);closeErr:=dst.Close();if copyErr!=nil{return copyErr};if closeErr!=nil{return closeErr};if written>=int64(diskGiB)*1024*1024*1024{return errors.New("immutable root filesystem does not fit encrypted ephemeral disk")}
	if err:=os.Chown(target,m.UID,m.GID);err!=nil{return err}
	baseInfo,err:=os.Stat(baseImage);if err!=nil{return err}
	workspaceBytes:=int64(diskGiB)*1024*1024*1024-baseInfo.Size()-2*1024*1024*1024
	if workspaceBytes<1024*1024*1024{return errors.New("encrypted disk cannot fit the immutable rootfs and a minimum 1 GiB workspace")}
	workspacePath:=filepath.Join(root,"var/lib/forgeos/workspace.ext4")
	workspace,err:=os.OpenFile(workspacePath,os.O_CREATE|os.O_EXCL|os.O_RDWR,0600);if err!=nil{return err}
	if err=workspace.Truncate(workspaceBytes);err!=nil{_ = workspace.Close();return err};if err=workspace.Close();err!=nil{return err}
	if err:=run(context.Background(),"/usr/sbin/mkfs.ext4","-F","-m","0",workspacePath);err!=nil{return fmt.Errorf("format encrypted guest workspace: %w",err)}
	if err:=os.Chown(workspacePath,m.UID,m.GID);err!=nil{return err}
	return nil
}

func (r *LinuxRuntime) setupNetwork(m runtimeMeta,cidrs []string)error{
	if err:=run(context.Background(),"/usr/sbin/ip","netns","add",m.NetNS);err!=nil{return err}
	if err:=run(context.Background(),"/usr/sbin/ip","link","add",m.HostVeth,"type","veth","peer","name",m.GuestVeth);err!=nil{return err}
	if err:=run(context.Background(),"/usr/sbin/ip","link","set",m.GuestVeth,"netns",m.NetNS);err!=nil{return err}
	if err:=run(context.Background(),"/usr/sbin/ip","addr","add",m.HostVethIP+"/30","dev",m.HostVeth);err!=nil{return err}
	if err:=run(context.Background(),"/usr/sbin/ip","link","set",m.HostVeth,"up");err!=nil{return err}
	ns:=func(args ...string)error{return run(context.Background(),"/usr/sbin/ip",append([]string{"netns","exec",m.NetNS,"ip"},args...)...)}
	if err:=ns("link","set","lo","up");err!=nil{return err}
	if err:=ns("addr","add",m.GuestVethIP+"/30","dev",m.GuestVeth);err!=nil{return err}
	if err:=ns("link","set",m.GuestVeth,"up");err!=nil{return err}
	if err:=ns("route","add","default","via",m.HostVethIP);err!=nil{return err}
	if err:=run(context.Background(),"/usr/sbin/ip","netns","exec",m.NetNS,"sysctl","-w","net.ipv4.ip_forward=1");err!=nil{return err}
	if err:=run(context.Background(),"/usr/sbin/ip","netns","exec",m.NetNS,"ip","tuntap","add","dev",m.Tap,"mode","tap","user",strconv.Itoa(m.UID));err!=nil{return err}
	if err:=ns("addr","add",m.GatewayIP+"/30","dev",m.Tap);err!=nil{return err}
	if err:=ns("link","set",m.Tap,"up");err!=nil{return err}
	allow:=make([]string,0,len(cidrs));for _,raw:=range cidrs{if e:=validateEgressCIDR(raw);e!=nil{return e};allow=append(allow,raw)}
	var host strings.Builder
	host.WriteString("table inet "+m.PolicyTable+" { chain input { type filter hook input priority -300; policy accept; iifname \""+m.HostVeth+"\" drop; } chain forward { type filter hook forward priority -300; policy accept; ")
	for _,cidr:=range allow{host.WriteString(fmt.Sprintf(`iifname "%s" oifname != "lo" ip saddr %s ip daddr %s tcp dport 443 accept; `,m.HostVeth,m.GuestIP,cidr))}
	for _,ip:=range r.cfg.DNSResolvers{
		host.WriteString(fmt.Sprintf(`iifname "%s" oifname != "lo" ip saddr %s ip daddr %s udp dport 53 accept; `,m.HostVeth,m.GuestIP,ip))
		host.WriteString(fmt.Sprintf(`iifname "%s" oifname != "lo" ip saddr %s ip daddr %s tcp dport 53 accept; `,m.HostVeth,m.GuestIP,ip))
	}
	host.WriteString(fmt.Sprintf(`oifname "%s" ct state established,related accept; oifname "%s" drop; iifname "%s" drop; } }\n`,m.HostVeth,m.HostVeth,m.HostVeth))
	host.WriteString("table ip "+m.NATTable+" { chain postrouting { type nat hook postrouting priority srcnat; policy accept; ip saddr "+m.NetworkCIDR+" masquerade; } }\n")
	if err:=runInput(context.Background(),"/usr/sbin/nft",[]byte(host.String()),"-f","-");err!=nil{return err}
	var inside strings.Builder
	inside.WriteString("table inet forgeos_guest { chain input { type filter hook input priority -300; policy accept; iifname \""+m.Tap+"\" drop; } chain forward { type filter hook forward priority -300; policy drop; ")
	for _,cidr:=range allow{inside.WriteString(fmt.Sprintf(`iifname "%s" oifname "%s" ip saddr %s ip daddr %s tcp dport 443 accept; `,m.Tap,m.GuestVeth,m.GuestIP,cidr))}
	for _,ip:=range r.cfg.DNSResolvers{
		inside.WriteString(fmt.Sprintf(`iifname "%s" oifname "%s" ip saddr %s ip daddr %s udp dport 53 accept; `,m.Tap,m.GuestVeth,m.GuestIP,ip))
		inside.WriteString(fmt.Sprintf(`iifname "%s" oifname "%s" ip saddr %s ip daddr %s tcp dport 53 accept; `,m.Tap,m.GuestVeth,m.GuestIP,ip))
	}
	inside.WriteString(fmt.Sprintf(`iifname "%s" oifname "%s" ct state established,related accept; iifname "%s" drop; } }\n`,m.GuestVeth,m.Tap,m.Tap))
	return runInput(context.Background(),"/usr/sbin/ip",[]byte(inside.String()),"netns","exec",m.NetNS,"nft","-f","-")
}

func (r *LinuxRuntime) launchFirecracker(m runtimeMeta,req ProvisionRequest,kernel string)error{
	kernelTarget:=filepath.Join(m.RootDir,"boot/vmlinux")
	src,err:=os.Open(kernel);if err!=nil{return err};defer src.Close()
	dst,err:=os.OpenFile(kernelTarget,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0500);if err!=nil{return err}
	_,e:=io.Copy(dst,src);ce:=dst.Close();if e!=nil{return e};if ce!=nil{return ce}
	if err:=os.Chown(kernelTarget,m.UID,m.GID);err!=nil{return err}
	if err:=run(context.Background(),"/usr/bin/setfacl","-m","u:"+strconv.Itoa(m.UID)+":rw","/dev/kvm");err!=nil{return err}
	apiSocket:=filepath.Join(m.RootDir,"run/firecracker.socket")
	args:=[]string{"--id",m.ID,"--exec-file",r.cfg.FirecrackerPath,"--uid",strconv.Itoa(m.UID),"--gid",strconv.Itoa(m.GID),"--chroot-base-dir",r.cfg.ChrootBase,"--cgroup-version","2","--parent-cgroup",filepath.Join(r.cfg.CgroupParent,m.ID),"--netns","/run/netns/"+m.NetNS,"--resource-limit","no-file=4096","--resource-limit","fsize="+strconv.FormatInt(int64(req.Resources.DiskGiB)*1024*1024*1024,10),"--new-pid-ns","--","--api-sock","/run/firecracker.socket"}
	cmd:=exec.Command(r.cfg.JailerPath,args...)
	cmd.Env=[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LANG=C","LC_ALL=C"}
	cmd.Stdout=io.Discard;cmd.Stderr=io.Discard
	if err:=cmd.Start();err!=nil{return fmt.Errorf("start Firecracker jailer: %w",err)}
	go func(){_ = cmd.Wait()}()
	if err:=waitForSocket(apiSocket,10*time.Second);err!=nil{_ = cmd.Process.Kill();return err}
	api:=newUnixAPI(apiSocket)
	machine:=map[string]any{"vcpu_count":req.Resources.CPUCores,"mem_size_mib":req.Resources.MemoryMiB,"smt":false}
	boot:=map[string]any{"kernel_image_path":"/boot/vmlinux","boot_args":fmt.Sprintf("reboot=k panic=1 pci=off 8250.nr_uarts=0 loglevel=1 ip=%s::%s:255.255.255.252::eth0:off",m.GuestIP,m.GatewayIP)}
	drive:=map[string]any{"drive_id":"rootfs","path_on_host":"/var/lib/forgeos/rootfs.ext4","is_root_device":true,"is_read_only":false}
	network:=map[string]any{"iface_id":"eth0","guest_mac":guestMAC(m.ID),"host_dev_name":m.Tap}
	vsock:=map[string]any{"guest_cid":3,"uds_path":"/run/forgeos-vsock.sock"}
	workspace:=map[string]any{"drive_id":"workspace","path_on_host":"/var/lib/forgeos/workspace.ext4","is_root_device":false,"is_read_only":false}
	for path,value:=range map[string]any{"/machine-config":machine,"/boot-source":boot,"/drives/rootfs":drive,"/drives/workspace":workspace,"/network-interfaces/eth0":network,"/vsock":vsock}{if err:=api.Put(path,value);err!=nil{_ = cmd.Process.Kill();return fmt.Errorf("configure Firecracker %s: %w",path,err)}}
	if err:=api.Put("/actions",map[string]any{"action_type":"InstanceStart"});err!=nil{_ = cmd.Process.Kill();return err}
	return nil
}

func (r *LinuxRuntime) sendBootstrap(m runtimeMeta,req ProvisionRequest)error{
	nonce,nonceErr:=randomUUID();if nonceErr!=nil{return nonceErr};issued:=time.Now().UTC();workerID:=req.WorkerID;if workerID==""{workerID=r.cfg.WorkerID};if !workerPattern.MatchString(workerID){return errors.New("invalid guest worker identity")};payload:=map[string]any{"schemaVersion":1,"jobId":req.JobID,"attempt":req.Attempt,"workerId":workerID,"architecture":req.Architecture,"imageDigest":req.ImageDigest,"resources":req.Resources,"apiBaseUrl":r.cfg.BootstrapAPIBaseURL,"bootstrapCredential":req.BootstrapCredential,"nonce":nonce,"issuedAt":issued,"expiresAt":issued.Add(180*time.Second)}
	// The guest verifies the Ed25519 signature using the pinned host key embedded in its immutable image.
	sig,err:=r.SignBootstrap(payload);if err!=nil{return err}
	envelope:=map[string]any{"payload":payload,"signature":sig}
	data,err:=json.Marshal(envelope);if err!=nil{return err}
	if len(data)>64*1024{return errors.New("bootstrap envelope too large")}
	deadline:=time.Now().Add(60*time.Second)
	for time.Now().Before(deadline){
		conn,err:=net.DialTimeout("unix",filepath.Join(m.RootDir,"run/forgeos-vsock.sock"),2*time.Second)
		if err==nil{
			_ = conn.SetDeadline(time.Now().Add(5*time.Second))
			if _,err=fmt.Fprintf(conn,"CONNECT %d\n",r.cfg.VsockPort);err==nil{
				line,readErr:=bufio.NewReader(conn).ReadString('\n')
				if readErr!=nil||!strings.HasPrefix(line,"OK"){_ = conn.Close();time.Sleep(250*time.Millisecond);continue}
				var hdr [4]byte;hdr[0]=byte(len(data)>>24);hdr[1]=byte(len(data)>>16);hdr[2]=byte(len(data)>>8);hdr[3]=byte(len(data))
				_,err=io.Copy(conn,bytes.NewReader(append(hdr[:],data...)))
			}
			if err==nil{_ = conn.SetReadDeadline(time.Now().Add(5*time.Second));ack,ackErr:=bufio.NewReader(conn).ReadString('\n');if ackErr==nil&&ack=="BOOTSTRAP_REDEEMED\n"{_ = conn.Close();return nil};err=errors.New("guest did not confirm bootstrap redemption")}
			_ = conn.Close()
		}
		time.Sleep(250*time.Millisecond)
	}
	return errors.New("guest vsock bootstrap endpoint did not become ready")
}

func (r *LinuxRuntime) SignBootstrap(value any)(string,error){return signCanonical(r.cfg.SigningKey,value)}

func (r *LinuxRuntime) firecrackerState(m runtimeMeta)(string,error){
	var out struct{State string `json:"state"`}
	err:=newUnixAPI(filepath.Join(m.RootDir,"run/firecracker.socket")).Get("/",&out)
	return out.State,err
}

func killRemainingCgroupProcesses(cgroupProcs string)error{
	remaining,err:=os.ReadFile(cgroupProcs);if err!=nil{return fmt.Errorf("read Firecracker cgroup after kill: %w",err)}
	if len(bytes.TrimSpace(remaining))==0{return nil}
	for _,raw:=range strings.Fields(string(remaining)){pid,_:=strconv.Atoi(raw);if pid>1{_ = syscall.Kill(pid,syscall.SIGKILL)}}
	deadline:=time.Now().Add(5*time.Second)
	for time.Now().Before(deadline){remaining,err=os.ReadFile(cgroupProcs);if err!=nil{return fmt.Errorf("recheck Firecracker cgroup after kill: %w",err)};if len(bytes.TrimSpace(remaining))==0{return nil};time.Sleep(50*time.Millisecond)}
	return errors.New("Firecracker processes remain; refusing to detach their resources")
}

func (r *LinuxRuntime) cleanup(m runtimeMeta)error{
	cgroupProcs:=filepath.Join(m.CgroupPath,"cgroup.procs")
	targetPIDs:=map[int]bool{};if m.FirecrackerPID>1{targetPIDs[m.FirecrackerPID]=true};if m.FirecrackerPID==0{if raw,e:=os.ReadFile(filepath.Join(m.RootDir,"firecracker.pid"));e==nil{if pid,e:=strconv.Atoi(strings.TrimSpace(string(raw)));e==nil&&pid>1&&r.processMatchesInstance(m,pid){targetPIDs[pid]=true;m.FirecrackerPID=pid}}};if b,e:=os.ReadFile(cgroupProcs);e==nil{for _,raw:=range strings.Fields(string(b)){pid,_:=strconv.Atoi(raw);if pid>1{targetPIDs[pid]=true}}}
	if _,e:=os.Stat(cgroupProcs);e==nil{
		if _,e=os.Stat(filepath.Join(m.CgroupPath,"cgroup.kill"));e==nil{if e=os.WriteFile(filepath.Join(m.CgroupPath,"cgroup.kill"),[]byte("1"),0200);e!=nil{return fmt.Errorf("kill Firecracker cgroup: %w",e)}}else{
			b,_:=os.ReadFile(cgroupProcs);for _,line:=range strings.Fields(string(b)){pid,_:=strconv.Atoi(line);if pid>1{_ = syscall.Kill(pid,syscall.SIGKILL)}}
		}
		deadline:=time.Now().Add(15*time.Second)
		for time.Now().Before(deadline){b,e:=os.ReadFile(cgroupProcs);if e!=nil||len(bytes.TrimSpace(b))==0{break};time.Sleep(100*time.Millisecond)}
		if cleanupErr:=killRemainingCgroupProcesses(cgroupProcs);cleanupErr!=nil{return cleanupErr}
	}
	if m.FirecrackerPID>1&&r.processMatchesInstance(m,m.FirecrackerPID){
		_ = syscall.Kill(m.FirecrackerPID,syscall.SIGKILL)
		deadline:=time.Now().Add(5*time.Second);for time.Now().Before(deadline)&&r.processMatchesInstance(m,m.FirecrackerPID){time.Sleep(50*time.Millisecond)}
		if r.processMatchesInstance(m,m.FirecrackerPID){return errors.New("Firecracker VMM remains alive after teardown signal")}
	}
	if err:=killKvmPitThreadsForCgroup(targetPIDs);err!=nil{return err}
	if exists,e:=nftTableExists("inet",m.PolicyTable);e!=nil{return e}else if exists{if e=run(context.Background(),"/usr/sbin/nft","delete","table","inet",m.PolicyTable);e!=nil{return fmt.Errorf("remove VM egress filter: %w",e)}}
	if exists,e:=nftTableExists("ip",m.NATTable);e!=nil{return e}else if exists{if e=run(context.Background(),"/usr/sbin/nft","delete","table","ip",m.NATTable);e!=nil{return fmt.Errorf("remove VM NAT rules: %w",e)}}
	if exists,e:=nftTableExists("inet",m.PolicyTable);e!=nil{return e}else if exists{return errors.New("VM egress filter remains after teardown")}
	if exists,e:=nftTableExists("ip",m.NATTable);e!=nil{return e}else if exists{return errors.New("VM NAT rules remain after teardown")}
	if exists,e:=ipLinkExists(m.HostVeth);e!=nil{return e}else if exists{if e=run(context.Background(),"/usr/sbin/ip","link","delete",m.HostVeth);e!=nil{return fmt.Errorf("remove VM host veth: %w",e)}}
	mounted,e:=isMountPoint(m.JailDir);if e!=nil{return e};if mounted{if e=run(context.Background(),"/usr/bin/umount",m.JailDir);e!=nil{return fmt.Errorf("unmount encrypted VM storage: %w",e)}}
	mounted,e=isMountPoint(m.JailDir);if e!=nil{return e};if mounted{return errors.New("encrypted VM storage remains mounted after teardown")}
	if _,e:=os.Stat(filepath.Join("/dev/mapper",m.Mapper));e==nil{if e=run(context.Background(),"/usr/sbin/cryptsetup","close",m.Mapper);e!=nil{return fmt.Errorf("close encrypted VM storage: %w",e)}}
	if _,e:=os.Stat(filepath.Join("/dev/mapper",m.Mapper));e==nil{return errors.New("encrypted VM mapping remains after teardown")}
	if _,e:=os.Stat(m.CgroupPath);e==nil{if e=os.Remove(m.CgroupPath);e!=nil{return fmt.Errorf("remove VM cgroup: %w",e)}}
	if _,e:=os.Stat(m.CgroupPath);e==nil{return errors.New("VM cgroup remains after teardown")}
	acl,aclErr:=runOutput("/usr/bin/getfacl","-cp","/dev/kvm");if aclErr!=nil{return fmt.Errorf("inspect KVM device ACL: %w",aclErr)}
	entry:="user:"+strconv.Itoa(m.UID)+":"
	if strings.Contains(string(acl),entry){if e=run(context.Background(),"/usr/bin/setfacl","-x","u:"+strconv.Itoa(m.UID),"/dev/kvm");e!=nil{return fmt.Errorf("remove KVM device ACL: %w",e)};acl,aclErr=runOutput("/usr/bin/getfacl","-cp","/dev/kvm");if aclErr!=nil||strings.Contains(string(acl),entry){return errors.New("per-VM KVM device ACL remains after teardown")}}
	if _,e:=os.Stat(filepath.Join("/run/netns",m.NetNS));e==nil{if e=run(context.Background(),"/usr/sbin/ip","netns","delete",m.NetNS);e!=nil{return fmt.Errorf("remove VM network namespace: %w",e)}}
	if _,e:=os.Stat(filepath.Join("/run/netns",m.NetNS));e==nil{return errors.New("VM network namespace remains after teardown")}
	if exists,e:=ipLinkExists(m.HostVeth);e!=nil{return e}else if exists{return errors.New("VM host network interface remains after teardown")}
	if mounted,e:=isMountPoint(m.JailDir);e!=nil{return e}else if mounted{return errors.New("encrypted VM storage remains mounted after teardown")}
	if _,e:=os.Stat(m.JailDir);e==nil{if e=os.RemoveAll(m.JailDir);e!=nil{return e}}
	statePath:=filepath.Join(r.cfg.StateDir,m.ID);if err:=os.RemoveAll(statePath);err!=nil{return err};if _,err:=os.Stat(statePath);!os.IsNotExist(err){return errors.New("ephemeral VM state remains after teardown")}
	delete(r.evidence,m.ID);delete(r.terminating,m.ID);delete(r.verifiedAt,m.ID)
	return nil
}
func (r *LinuxRuntime) terminateAllForHostDrift(cause error)error{
	entries,_:=os.ReadDir(r.cfg.StateDir);var errs []error
	for _,entry:=range entries{if !entry.IsDir()||!instancePattern.MatchString(entry.Name()){continue};if m,e:=r.readMeta(entry.Name());e==nil{m.Phase="terminating";r.terminating[m.ID]=true;_ = r.writeMeta(m);if e=r.cleanup(m);e!=nil{errs=append(errs,e)}}}
	return errors.Join(append([]error{cause},errs...)...)
}
func (r *LinuxRuntime) verifyCgroupLimits(m runtimeMeta)error{
	read:=func(name string)(string,error){b,e:=os.ReadFile(filepath.Join(m.CgroupPath,name));return strings.TrimSpace(string(b)),e}
	cpu,err:=read("cpu.max");if err!=nil||cpu!=fmt.Sprintf("%d 100000",m.Resources.CPUCores*100000){return errors.New("VM CPU quota is not enforced")}
	memory,err:=read("memory.max");if err!=nil||memory!=strconv.FormatInt(int64(m.Resources.MemoryMiB+512)*1024*1024,10){return errors.New("VM memory limit is not enforced")}
	swap,err:=read("memory.swap.max");if err!=nil||swap!="0"{return errors.New("VM swap is not disabled")}
	oom,err:=read("memory.oom.group");if err!=nil||oom!="1"{return errors.New("VM memory OOM group is not enabled")}
	pids,err:=read("pids.max");if err!=nil||pids!=strconv.Itoa(m.Resources.ProcessLimit){return errors.New("VM host process limit is not enforced")}
	st,err:=os.Stat(m.DiskPath);if err!=nil{return err};if st.Size()!=int64(m.Resources.DiskGiB)*1024*1024*1024{return errors.New("encrypted VM disk size does not match its hard quota")};if sys,ok:=st.Sys().(*syscall.Stat_t);!ok||sys.Blocks*512<st.Size(){return errors.New("encrypted VM disk capacity is not physically reserved")};mounted,err:=isMountPoint(m.JailDir);if err!=nil||!mounted{return errors.New("encrypted VM workspace is not mounted")};if _,err:=os.Stat(filepath.Join("/dev/mapper",m.Mapper));err!=nil{return errors.New("encrypted VM block mapping is unavailable")};if !m.Deadline.After(m.CreatedAt)||m.Deadline.Sub(m.CreatedAt)>time.Duration(m.Resources.WallTimeSeconds)*time.Second+time.Second{return errors.New("VM wall-time deadline is invalid")};mapperInfo,err:=os.Stat(filepath.Join("/dev/mapper",m.Mapper));if err!=nil{return errors.New("encrypted VM block device is unavailable")};sys,ok:=mapperInfo.Sys().(*syscall.Stat_t);if !ok{return errors.New("cannot identify encrypted VM block device")};major,minor:=unixMajor(uint64(sys.Rdev)),unixMinor(uint64(sys.Rdev));if _,err:=os.Stat(fmt.Sprintf("/sys/dev/block/%d:%d",major,minor));err!=nil{return errors.New("encrypted VM block device is not registered in sysfs")}
	ioMax,err:=read("io.max");if err!=nil{return err};expected:=fmt.Sprintf("%d:%d rbps=%d wbps=%d riops=1000 wiops=1000",major,minor,r.cfg.IOBytesPerSecond,r.cfg.IOBytesPerSecond);if !strings.Contains(ioMax,expected){return errors.New("VM disk I/O limit is not enforced")}
	return nil
}
func (r *LinuxRuntime) verifyNetworkIsolation(m runtimeMeta)error{
	host,err:=runOutput("/usr/sbin/nft","list","table","inet",m.PolicyTable);if err!=nil{return err}
	inside,err:=runOutput("/usr/sbin/ip","netns","exec",m.NetNS,"/usr/sbin/nft","list","table","inet","forgeos_guest");if err!=nil{return err}
	nat,err:=runOutput("/usr/sbin/nft","list","table","ip",m.NATTable);if err!=nil{return err}
	h,i,n:=string(host),string(inside),string(nat)
	hostInput,ok:=nftChain(h,"input");if !ok{return errors.New("host input firewall chain is missing")}
	hostForward,ok:=nftChain(h,"forward");if !ok{return errors.New("host forward firewall chain is missing")}
	insideInput,ok:=nftChain(i,"input");if !ok{return errors.New("guest namespace input firewall chain is missing")}
	insideForward,ok:=nftChain(i,"forward");if !ok{return errors.New("guest namespace forward firewall chain is missing")}
	if strings.Count(h,"chain ")!=2||strings.Count(i,"chain ")!=2||strings.Count(n,"chain ")!=1{return errors.New("unexpected firewall chain added to a ForgeOS-owned table")}
	if !strings.Contains(hostInput,"policy accept")||!strings.Contains(hostForward,"policy accept")||!strings.Contains(insideInput,"policy accept")||!strings.Contains(insideForward,"policy drop"){return errors.New("firewall chain default policies changed")}
	hostDrop:=fmt.Sprintf("iifname \"%s\" drop",m.HostVeth)
	insideDrop:=fmt.Sprintf("iifname \"%s\" drop",m.Tap)
	if !strings.Contains(hostInput,hostDrop)||!strings.Contains(hostForward,hostDrop)||!strings.Contains(insideInput,insideDrop)||!strings.Contains(insideForward,insideDrop){return errors.New("firewall namespace boundary drop rule is missing")}
	hostExpected:=make([][]string,0,len(m.EgressCIDRs)+2*len(r.cfg.DNSResolvers)+1)
	insideExpected:=make([][]string,0,len(m.EgressCIDRs)+2*len(r.cfg.DNSResolvers)+1)
	for _,cidr:=range m.EgressCIDRs{
		hostExpected=append(hostExpected,[]string{fmt.Sprintf("iifname \"%s\"",m.HostVeth),`oifname != "lo"`,"ip saddr "+m.GuestIP,"ip daddr "+cidr,"tcp dport 443"})
		insideExpected=append(insideExpected,[]string{fmt.Sprintf("iifname \"%s\"",m.Tap),fmt.Sprintf("oifname \"%s\"",m.GuestVeth),"ip saddr "+m.GuestIP,"ip daddr "+cidr,"tcp dport 443"})
	}
	for _,resolver:=range r.cfg.DNSResolvers{
		hostExpected=append(hostExpected,[]string{fmt.Sprintf("iifname \"%s\"",m.HostVeth),`oifname != "lo"`,"ip saddr "+m.GuestIP,"ip daddr "+resolver,"udp dport 53"})
		hostExpected=append(hostExpected,[]string{fmt.Sprintf("iifname \"%s\"",m.HostVeth),`oifname != "lo"`,"ip saddr "+m.GuestIP,"ip daddr "+resolver,"tcp dport 53"})
		insideExpected=append(insideExpected,[]string{fmt.Sprintf("iifname \"%s\"",m.Tap),fmt.Sprintf("oifname \"%s\"",m.GuestVeth),"ip saddr "+m.GuestIP,"ip daddr "+resolver,"udp dport 53"})
		insideExpected=append(insideExpected,[]string{fmt.Sprintf("iifname \"%s\"",m.Tap),fmt.Sprintf("oifname \"%s\"",m.GuestVeth),"ip saddr "+m.GuestIP,"ip daddr "+resolver,"tcp dport 53"})
	}
	hostExpected=append(hostExpected,[]string{fmt.Sprintf("oifname \"%s\"",m.HostVeth),"ct state established,related"})
	insideExpected=append(insideExpected,[]string{fmt.Sprintf("iifname \"%s\"",m.GuestVeth),fmt.Sprintf("oifname \"%s\"",m.Tap),"ct state established,related"})
	if err:=verifyExactAcceptRules(hostForward,hostExpected);err!=nil{return fmt.Errorf("host egress firewall drift: %w",err)}
	if err:=verifyExactAcceptRules(insideForward,insideExpected);err!=nil{return fmt.Errorf("guest egress firewall drift: %w",err)}
	if len(extractAcceptRules(hostInput))!=0||len(extractAcceptRules(insideInput))!=0{return errors.New("firewall input chain contains an unexpected accept rule")}
	if strings.Index(hostForward,hostDrop)<lastRuleIndex(hostForward," accept"){return errors.New("host forwarding drop rule does not follow all allowlisted rules")}
	if strings.Index(insideForward,insideDrop)<lastRuleIndex(insideForward," accept"){return errors.New("guest forwarding drop rule does not follow all allowlisted rules")}
	if !strings.Contains(n,"ip saddr "+m.NetworkCIDR+" masquerade")||strings.Count(n,"masquerade")!=1{return errors.New("NAT table does not contain exactly the per-VM source masquerade rule")}
	hostForwarding,err:=os.ReadFile("/proc/sys/net/ipv4/ip_forward");if err!=nil||strings.TrimSpace(string(hostForwarding))!="1"{return errors.New("host IPv4 forwarding is not enabled")}
	namespaceForwarding,err:=runOutput("/usr/sbin/ip","netns","exec",m.NetNS,"/usr/sbin/sysctl","-n","net.ipv4.ip_forward");if err!=nil||strings.TrimSpace(string(namespaceForwarding))!="1"{return errors.New("guest namespace IPv4 forwarding is not enabled")}
	return nil
}

func nftChain(table,name string)(string,bool){
	marker:="chain "+name+" {"
	start:=strings.Index(table,marker);if start<0{return "",false}
	end:=strings.Index(table[start:],"}");if end<0{return "",false}
	return table[start:start+end+1],true
}
func extractAcceptRules(chain string)[]string{
	var rules []string
	for _,line:=range strings.Split(chain,"\n"){
		line=strings.TrimSpace(line)
		if strings.Contains(line," accept")&&!strings.Contains(line,"policy "){rules=append(rules,line)}
	}
	return rules
}
func verifyExactAcceptRules(chain string,expected [][]string)error{
	actual:=extractAcceptRules(chain)
	if len(actual)!=len(expected){return fmt.Errorf("expected %d accept rules, found %d",len(expected),len(actual))}
	matched:=make([]bool,len(expected))
	for _,rule:=range actual{
		found:=false
		for i,parts:=range expected{
			if matched[i]{continue}
			ok:=true
			for _,part:=range parts{if !strings.Contains(rule,part){ok=false;break}}
			if ok{matched[i]=true;found=true;break}
		}
		if !found{return fmt.Errorf("unexpected accept rule: %s",rule)}
	}
	return nil
}
func lastRuleIndex(chain,needle string)int{
	last:=-1;offset:=0
	for{idx:=strings.Index(chain[offset:],needle);if idx<0{return last};last=offset+idx;offset=last+len(needle)}
}

func unixMajor(dev uint64)uint64{return (dev>>8)&0xfff|(dev>>32)&0xfffff000}
func unixMinor(dev uint64)uint64{return dev&0xff|(dev>>12)&0xffffff00}

func (r *LinuxRuntime) r.verifyNetworkPools()error{
	owned:=map[string]bool{}
	entries,err:=os.ReadDir(r.cfg.StateDir);if err!=nil&&!os.IsNotExist(err){return err}
	for _,entry:=range entries{
		if !entry.IsDir()||!instancePattern.MatchString(entry.Name()){continue}
		meta,err:=r.readMeta(entry.Name());if err!=nil{return fmt.Errorf("cannot verify ownership of VM network interfaces: %w",err)}
		owned[meta.HostVeth]=true;owned[meta.GuestVeth]=true
	}
	return verifyNetworkPools(owned)
}

func verifyNetworkPools(owned map[string]bool)error{
	out,err:=runOutput("/usr/sbin/ip","-4","route","show","table","all");if err!=nil{return fmt.Errorf("inspect host IPv4 routes: %w",err)}
	pools:=[]netip.Prefix{netip.MustParsePrefix("10.252.0.0/16"),netip.MustParsePrefix("10.253.0.0/16")}
	for _,line:=range strings.Split(string(out),"\n"){
		fields:=strings.Fields(line);isOwned:=false
		for i,token:=range fields{if token=="dev"&&i+1<len(fields)&&owned[fields[i+1]]{isOwned=true;break}}
		if isOwned{continue}
		for _,token:=range fields{
			if p,e:=netip.ParsePrefix(token);e==nil{
				for _,pool:=range pools{if p.Contains(pool.Addr())||pool.Contains(p.Addr()){return fmt.Errorf("host route %s overlaps reserved Firecracker network pool %s",p,pool)}}
			}
			if a,e:=netip.ParseAddr(token);e==nil{
				for _,pool:=range pools{if pool.Contains(a){return fmt.Errorf("host address %s overlaps reserved Firecracker network pool %s",a,pool)}}
			}
		}
	}
	return nil
}

func verifyHostHardening()error{
	swaps,err:=os.ReadFile("/proc/swaps");if err!=nil{return err};if len(strings.Fields(string(swaps)))>5{return errors.New("host swap must be disabled before running untrusted microVMs")}
	if b,err:=os.ReadFile("/sys/kernel/mm/ksm/run");err==nil&&strings.TrimSpace(string(b))!="0"{return errors.New("kernel same-page merging must be disabled")}
	if b,err:=os.ReadFile("/sys/devices/system/cpu/smt/active");err==nil&&strings.TrimSpace(string(b))=="1"{return errors.New("simultaneous multithreading must be disabled for tenant isolation")}
	forwarding,err:=os.ReadFile("/proc/sys/net/ipv4/ip_forward");if err!=nil||strings.TrimSpace(string(forwarding))!="1"{return errors.New("host net.ipv4.ip_forward must be enabled by host configuration before ForgeOS provisioning")}
	return nil
}
func (r *LinuxRuntime) moveKvmPitThreads()error{
	procs,err:=os.ReadDir("/proc");if err!=nil{return err}
	owners:=map[int]string{}
	entries,err:=os.ReadDir(r.cfg.StateDir);if err!=nil&&!os.IsNotExist(err){return err}
	for _,entry:=range entries{if !entry.IsDir()||!instancePattern.MatchString(entry.Name()){continue};m,e:=r.readMeta(entry.Name());if e!=nil{continue};b,e:=os.ReadFile(filepath.Join(m.CgroupPath,"cgroup.procs"));if e!=nil{continue};if m.FirecrackerPID>1{owners[m.FirecrackerPID]=m.CgroupPath}else{for _,raw:=range strings.Fields(string(b)){pid,_:=strconv.Atoi(raw);if pid>1&&r.processMatchesInstance(m,pid){owners[pid]=m.CgroupPath}}}}
	for _,entry:=range procs{threadPID,e:=strconv.Atoi(entry.Name());if e!=nil{continue};comm,e:=os.ReadFile(filepath.Join("/proc",entry.Name(),"comm"));if e!=nil{continue};name:=strings.TrimSpace(string(comm));if !strings.HasPrefix(name,"kvm-pit/"){continue};targetPID,e:=strconv.Atoi(strings.TrimPrefix(name,"kvm-pit/"));if e!=nil{continue};path,ok:=owners[targetPID];if !ok{continue};group,e:=os.ReadFile(filepath.Join(path,"cgroup.procs"));if e!=nil{return e};found:=false;for _,raw:=range strings.Fields(string(group)){pid,_:=strconv.Atoi(raw);if pid==threadPID{found=true;break}};if found{continue};if e=os.WriteFile(filepath.Join(path,"cgroup.procs"),[]byte(strconv.Itoa(threadPID)),0644);e!=nil{if _,statErr:=os.Stat(filepath.Join("/proc",entry.Name()));os.IsNotExist(statErr){continue};return fmt.Errorf("move KVM PIT thread %d into VM cgroup: %w",threadPID,e)};verify,e:=os.ReadFile(filepath.Join(path,"cgroup.procs"));if e!=nil||!strings.Contains(" "+string(verify)+" "," "+strconv.Itoa(threadPID)+" "){return fmt.Errorf("KVM PIT thread %d was not confirmed in VM cgroup",threadPID)}}
	return nil
}
func (r *LinuxRuntime) findFirecrackerPID(m runtimeMeta)(int,error){
	if raw,err:=os.ReadFile(filepath.Join(m.RootDir,"firecracker.pid"));err==nil{if pid,e:=strconv.Atoi(strings.TrimSpace(string(raw)));e==nil&&pid>1&&r.processMatchesInstance(m,pid){return pid,nil}}
	b,err:=os.ReadFile(filepath.Join(m.CgroupPath,"cgroup.procs"));if err!=nil{return 0,err}
	for _,raw:=range strings.Fields(string(b)){pid,e:=strconv.Atoi(raw);if e==nil&&r.processMatchesInstance(m,pid){return pid,nil}}
	return 0,errors.New("jailer PID file and enforced cgroup do not identify a live Firecracker process")
}
func (r *LinuxRuntime) processMatchesInstance(m runtimeMeta,pid int)bool{
	comm,err:=os.ReadFile(filepath.Join("/proc",strconv.Itoa(pid),"comm"));if err!=nil||!strings.Contains(strings.ToLower(string(comm)),"firecracker"){return false}
	expected:=filepath.Join(m.RootDir,filepath.Base(r.cfg.FirecrackerPath))
	actual,err:=os.Stat(filepath.Join("/proc",strconv.Itoa(pid),"exe"));if err!=nil{return false}
	want,err:=os.Stat(expected);if err!=nil{return false}
	return os.SameFile(actual,want)
}
func (r *LinuxRuntime) verifyFirecrackerInCgroup(m runtimeMeta)error{
	b,err:=os.ReadFile(filepath.Join(m.CgroupPath,"cgroup.procs"));if err!=nil{return err}
	for _,raw:=range strings.Fields(string(b)){pid,e:=strconv.Atoi(raw);if e==nil&&pid==m.FirecrackerPID&&r.processMatchesInstance(m,pid){return nil}}
	return errors.New("Firecracker VMM is not present in its enforced cgroup")
}
func killKvmPitThreadsForCgroup(targets map[int]bool)error{
	entries,err:=os.ReadDir("/proc");if err!=nil{return err}
	var killed []int
	for _,entry:=range entries{threadPID,e:=strconv.Atoi(entry.Name());if e!=nil{continue};comm,e:=os.ReadFile(filepath.Join("/proc",entry.Name(),"comm"));if e!=nil{continue};name:=strings.TrimSpace(string(comm));if !strings.HasPrefix(name,"kvm-pit/"){continue};target,e:=strconv.Atoi(strings.TrimPrefix(name,"kvm-pit/"));if e!=nil||!targets[target]{continue};if e=syscall.Kill(threadPID,syscall.SIGKILL);e==nil{killed=append(killed,threadPID)}else if !errors.Is(e,syscall.ESRCH){return fmt.Errorf("terminate KVM PIT thread %d: %w",threadPID,e)}}
	deadline:=time.Now().Add(2*time.Second);for time.Now().Before(deadline){alive:=false;for _,pid:=range killed{if _,e:=os.Stat(filepath.Join("/proc",strconv.Itoa(pid)));e==nil{alive=true;break}};if !alive{return nil};time.Sleep(50*time.Millisecond)}
	for _,pid:=range killed{if _,e:=os.Stat(filepath.Join("/proc",strconv.Itoa(pid)));e==nil{return fmt.Errorf("KVM PIT thread %d remains after termination",pid)}}
	return nil
}

func nftTableExists(family,table string)(bool,error){ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel();cmd:=exec.CommandContext(ctx,"/usr/sbin/nft","list","table",family,table);cmd.Env=[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LANG=C","LC_ALL=C"};out,err:=cmd.CombinedOutput();if err==nil{return true,nil};if _,ok:=err.(*exec.ExitError);ok&&strings.Contains(string(out),"No such file or directory"){return false,nil};return false,fmt.Errorf("inspect nftables table %s/%s: %w: %s",family,table,err,strings.TrimSpace(string(out)))}
func ipLinkExists(name string)(bool,error){ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel();cmd:=exec.CommandContext(ctx,"/usr/sbin/ip","link","show","dev",name);cmd.Env=[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LANG=C","LC_ALL=C"};out,err:=cmd.CombinedOutput();if err==nil{return true,nil};if _,ok:=err.(*exec.ExitError);ok&&strings.Contains(string(out),"does not exist"){return false,nil};return false,fmt.Errorf("inspect interface %s: %w: %s",name,err,strings.TrimSpace(string(out)))}

func isMountPoint(path string)(bool,error){b,e:=os.ReadFile("/proc/self/mountinfo");if e!=nil{return false,e};clean:=filepath.Clean(path);for _,line:=range strings.Split(string(b),"\n"){f:=strings.Fields(line);if len(f)>4&&f[4]==clean{return true,nil}};return false,nil}
func (r *LinuxRuntime) Recover()error{r.mu.Lock();defer r.mu.Unlock();entries,e:=os.ReadDir(r.cfg.StateDir);if os.IsNotExist(e){return nil};if e!=nil{return e};var errs []error;for _,entry:=range entries{if !entry.IsDir()||!instancePattern.MatchString(entry.Name()){continue};m,e:=r.readMeta(entry.Name());if os.IsNotExist(e){_ = os.RemoveAll(filepath.Join(r.cfg.StateDir,entry.Name()));continue};if e!=nil{errs=append(errs,e);continue};if e=r.cleanup(m);e!=nil{errs=append(errs,e)}};if len(errs)>0{return errors.Join(errs...)};return nil}
func (r *LinuxRuntime) SweepExpired()error{
	r.mu.Lock();defer r.mu.Unlock()
	entries,e:=os.ReadDir(r.cfg.StateDir);if os.IsNotExist(e){return nil};if e!=nil{return e}
	hasVM:=false;for _,entry:=range entries{if entry.IsDir()&&instancePattern.MatchString(entry.Name()){hasVM=true;break}}
	if !hasVM{return nil}
	if time.Since(r.hostVerifiedAt)>=5*time.Second{
		if err:=verifyHostHardening();err!=nil{return r.terminateAllForHostDrift(err)}
		if err:=r.verifyNetworkPools();err!=nil{return r.terminateAllForHostDrift(err)}
		if err:=r.moveKvmPitThreads();err!=nil{return r.terminateAllForHostDrift(err)}
		r.hostVerifiedAt=time.Now()
	}
	var errs []error
	for _,entry:=range entries{
		if !entry.IsDir()||!instancePattern.MatchString(entry.Name()){continue}
		m,e:=r.readMeta(entry.Name());if os.IsNotExist(e){_ = os.RemoveAll(filepath.Join(r.cfg.StateDir,entry.Name()));continue};if e!=nil{errs=append(errs,e);continue}
		if (m.Phase=="running"||m.Phase=="prepared")&&!r.terminating[m.ID]&&!time.Now().After(m.Deadline){
			if time.Since(r.verifiedAt[m.ID])>=5*time.Second{
				verifyErr:=r.verifyFirecrackerInCgroup(m);if verifyErr==nil{verifyErr=r.verifyCgroupLimits(m)};if verifyErr==nil{verifyErr=r.verifyNetworkIsolation(m)}
				if verifyErr!=nil{m.Phase="terminating";r.terminating[m.ID]=true;_ = r.writeMeta(m);if e=r.cleanup(m);e!=nil{errs=append(errs,e)};errs=append(errs,fmt.Errorf("VM %s isolation drift: %w",m.ID,verifyErr));continue}
				r.verifiedAt[m.ID]=time.Now()
			}
			continue
		}
		m.Phase="terminating";r.terminating[m.ID]=true;_ = r.writeMeta(m);if e=r.cleanup(m);e!=nil{errs=append(errs,e)}
	}
	if len(errs)>0{return errors.Join(errs...)};return nil
}
func verifyImageDigest(path,digest string)error{f,e:=os.Open(path);if e!=nil{return e};defer f.Close();h:=sha256.New();if _,e=io.Copy(h,f);e!=nil{return e};if "sha256:"+hex.EncodeToString(h.Sum(nil))!=digest{return errors.New("worker image bytes do not match the requested immutable SHA-256 digest")};return nil}
func (r *LinuxRuntime) writeMeta(m runtimeMeta)error{b,e:=json.Marshal(m);if e!=nil{return e};tmp:=filepath.Join(r.cfg.StateDir,m.ID,"runtime.json.tmp");if e=os.WriteFile(tmp,b,0600);e!=nil{return e};return os.Rename(tmp,filepath.Join(r.cfg.StateDir,m.ID,"runtime.json"))}
func (r *LinuxRuntime) readMeta(id string)(runtimeMeta,error){if !instancePattern.MatchString(id){return runtimeMeta{},errors.New("invalid instance ID")};b,e:=os.ReadFile(filepath.Join(r.cfg.StateDir,id,"runtime.json"));if e!=nil{return runtimeMeta{},e};var m runtimeMeta;e=json.Unmarshal(b,&m);return m,e}

func waitForSocket(path string,d time.Duration)error{until:=time.Now().Add(d);for time.Now().Before(until){if st,e:=os.Stat(path);e==nil&&st.Mode()&os.ModeSocket!=0{return nil};time.Sleep(50*time.Millisecond)};return errors.New("Firecracker API socket did not become ready")}
type unixAPI struct{client *http.Client}
func newUnixAPI(path string)*unixAPI{tr:=&http.Transport{DialContext:func(ctx context.Context,_,_ string)(net.Conn,error){return (&net.Dialer{Timeout:2*time.Second}).DialContext(ctx,"unix",path)}};return &unixAPI{client:&http.Client{Transport:tr,Timeout:3*time.Second}}}
func (u *unixAPI) Put(path string,v any)error{b,e:=json.Marshal(v);if e!=nil{return e};req,e:=http.NewRequest(http.MethodPut,"http://localhost"+path,bytes.NewReader(b));if e!=nil{return e};req.Header.Set("Content-Type","application/json");resp,e:=u.client.Do(req);if e!=nil{return e};defer resp.Body.Close();if resp.StatusCode<200||resp.StatusCode>=300{body,_:=io.ReadAll(io.LimitReader(resp.Body,2048));return fmt.Errorf("Firecracker API %s returned %d: %s",path,resp.StatusCode,strings.TrimSpace(string(body)))};return nil}
func (u *unixAPI) Get(path string,v any)error{resp,e:=u.client.Get("http://localhost"+path);if e!=nil{return e};defer resp.Body.Close();if resp.StatusCode!=200{return fmt.Errorf("Firecracker API returned %d",resp.StatusCode)};return json.NewDecoder(io.LimitReader(resp.Body,4096)).Decode(v)}

func runOutput(path string,args ...string)([]byte,error){ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel();cmd:=exec.CommandContext(ctx,path,args...);cmd.Env=[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LANG=C","LC_ALL=C"};return cmd.Output()}
func run(ctx context.Context,path string,args ...string)error{if _,ok:=ctx.Deadline();!ok{var cancel context.CancelFunc;ctx,cancel=context.WithTimeout(ctx,30*time.Second);defer cancel()};cmd:=exec.CommandContext(ctx,path,args...);cmd.Env=[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LANG=C","LC_ALL=C"};out,err:=cmd.CombinedOutput();if err!=nil{return fmt.Errorf("%s failed (%v): %s",filepath.Base(path),err,strings.TrimSpace(string(out)))};return nil}
func runInput(ctx context.Context,path string,input []byte,args ...string)error{if _,ok:=ctx.Deadline();!ok{var cancel context.CancelFunc;ctx,cancel=context.WithTimeout(ctx,30*time.Second);defer cancel()};cmd:=exec.CommandContext(ctx,path,args...);cmd.Env=[]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin","LANG=C","LC_ALL=C"};cmd.Stdin=bytes.NewReader(input);out,err:=cmd.CombinedOutput();if err!=nil{return fmt.Errorf("%s failed (%v): %s",filepath.Base(path),err,strings.TrimSpace(string(out)))};return nil}
func guestMAC(id string)string{h:=sha256.Sum256([]byte(id));return fmt.Sprintf("02:fc:%02x:%02x:%02x:%02x",h[0],h[1],h[2],h[3])}

