package buildworker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var commitPattern = regexp.MustCompile(`^[a-fA-F0-9]{40}$`)
var githubPartPattern = regexp.MustCompile("^[A-Za-z0-9_.-]+$")
var codenamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)
var branchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$`)

type manifestFileSnapshot struct {
	Path string `json:"path"`
	Content string `json:"content"`
	SHA256 string `json:"sha256"`
}

type manifestProjectLock struct {
	Path string `json:"path"`
	Name string `json:"name"`
	RepositoryURL string `json:"repositoryUrl"`
	Revision string `json:"revision"`
}

type Snapshot struct {
	SchemaVersion int `json:"schemaVersion"`
	Configuration struct {
		ID string `json:"id"`
		Name string `json:"name"`
		ROMBase string `json:"romBase"`
		RootMethod string `json:"rootMethod"`
		ManifestRevision string `json:"manifestRevision"`
		Options struct {
			IncludeGapps bool `json:"includeGapps"`
			IncludeMicroG bool `json:"includeMicroG"`
			DebloatPackages []string `json:"debloatPackages"`
			FeatureFlags map[string]bool `json:"featureFlags"`
		} `json:"options"`
	} `json:"configuration"`
	Device struct {
		ID string `json:"id"`
		Codename string `json:"codename"`
		Architecture string `json:"architecture"`
		Manufacturer string `json:"manufacturer"`
		Model string `json:"model"`
	} `json:"device"`
	Manifest struct {
		Path string `json:"path"`
		Branch string `json:"branch"`
		SHA256 string `json:"sha256"`
		Content string `json:"content"`
	} `json:"manifest"`
	ManifestFiles []manifestFileSnapshot `json:"manifestFiles"`
	ManifestProjects []manifestProjectLock `json:"manifestProjects"`
	DeviceTree struct {
		RepositoryURL string `json:"repositoryUrl"`
		Branch string `json:"branch"`
		SourcePath string `json:"sourcePath"`
		CommitSHA string `json:"commitSha"`
	} `json:"deviceTree"`
	SourceInputs []struct {
		SourceKind string `json:"sourceKind"`
		ROMBase *string `json:"romBase"`
		RepositoryURL string `json:"repositoryUrl"`
		Branch string `json:"branch"`
		SourcePath string `json:"sourcePath"`
		CommitSHA string `json:"commitSha"`
	} `json:"sourceInputs"`
	ValidationReport json.RawMessage `json:"validationReport"`
	ConfigurationUpdatedAt json.RawMessage `json:"configurationUpdatedAt"`
}

func canonicalJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil { return nil, err }
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF { return nil, errors.New("snapshot has trailing JSON data") }
	return canonicalValue(value)
}
func canonicalValue(v any) ([]byte,error) {
	switch x:=v.(type) {
	case map[string]any:
		keys:=make([]string,0,len(x));for k:=range x{for i:=0;i<len(k);i++{if k[i]>=0x80{return nil,errors.New("snapshot object keys must be ASCII")}};keys=append(keys,k)};sort.Strings(keys)
		var b bytes.Buffer;b.WriteByte('{')
		for i,k:=range keys{if i>0{b.WriteByte(',')};kb,e:=canonicalJSONString(k);if e!=nil{return nil,e};vb,e:=canonicalValue(x[k]);if e!=nil{return nil,e};b.Write(kb);b.WriteByte(':');b.Write(vb)}
		b.WriteByte('}');return b.Bytes(),nil
	case []any:
		var b bytes.Buffer;b.WriteByte('[');for i,a:=range x{if i>0{b.WriteByte(',')};z,e:=canonicalValue(a);if e!=nil{return nil,e};b.Write(z)};b.WriteByte(']');return b.Bytes(),nil
	case string:
		return canonicalJSONString(x)
	case json.Number:
		f,err:=strconv.ParseFloat(string(x),64)
		if err!=nil || f!=f || f>9007199254740991 || f< -9007199254740991 || f!=float64(int64(f)) { return nil,errors.New("snapshot numbers must be safe integers") }
		if f==0 { return []byte("0"),nil }
		return []byte(strconv.FormatFloat(f,'f',0,64)),nil
	default:return json.Marshal(v)
	}
}
func canonicalJSONString(value string) ([]byte,error) {
	encoded,err:=json.Marshal(value);if err!=nil{return nil,err}
	for _,pair:=range [][2]string{{`\u003c`,"<"},{`\u003e`,">"},{`\u0026`,"&"},{`\u2028`,"\u2028"},{`\u2029`,"\u2029"}} {
		encoded=bytes.ReplaceAll(encoded,[]byte(pair[0]),[]byte(pair[1]))
	}
	return encoded,nil
}
func ParseSnapshot(raw []byte, expected string) (Snapshot,error) {
	var s Snapshot
	if !digestPattern.MatchString(expected){return s,errors.New("expected snapshot digest is invalid")}
	canonical,err:=canonicalJSON(raw);if err!=nil{return s,fmt.Errorf("canonicalize snapshot: %w",err)}
	sum:=sha256.Sum256(canonical);if hex.EncodeToString(sum[:])!=expected{return s,errors.New("immutable snapshot SHA-256 mismatch")}
	dec:=json.NewDecoder(bytes.NewReader(raw));dec.DisallowUnknownFields()
	if err:=dec.Decode(&s);err!=nil{return s,fmt.Errorf("decode immutable snapshot: %w",err)}
	if s.SchemaVersion!=1{return s,errors.New("unsupported build snapshot schema")}
	if s.Configuration.ID==""||s.Device.ID==""||!codenamePattern.MatchString(s.Device.Codename){return s,errors.New("snapshot device or configuration identity is invalid")}
	if s.Configuration.ROMBase!="lineage"&&s.Configuration.ROMBase!="crdroid"{return s,errors.New("unsupported ROM base")}
	if s.Configuration.ManifestRevision==""{s.Configuration.ManifestRevision=s.Manifest.Branch}
	if !validGitRef(s.Configuration.ManifestRevision){return s,errors.New("manifest revision must be an explicit valid branch or tag")}
	if !validGitRef(s.Manifest.Branch){return s,errors.New("device manifest branch is invalid")}
	if s.Configuration.RootMethod!="none"{return s,fmt.Errorf("root method %q is not supported by this build-worker release",s.Configuration.RootMethod)}
	if s.Configuration.Options.IncludeGapps||s.Configuration.Options.IncludeMicroG||len(s.Configuration.Options.DebloatPackages)>0{return s,errors.New("GApps, microG, and debloat options are not supported by this build-worker release")}
	for name,enabled:=range s.Configuration.Options.FeatureFlags{if enabled{return s,fmt.Errorf("feature flag %q is not supported by this build-worker release",name)}}
	if s.Device.Architecture!="arm64"&&s.Device.Architecture!="arm"&&s.Device.Architecture!="x86_64"{return s,errors.New("unsupported target architecture")}
	expectedManifest:="default.xml";if s.Configuration.ROMBase=="crdroid"{expectedManifest="snippets/crdroid.xml"}
	if s.Manifest.Path!=expectedManifest||s.Manifest.Branch==""||len(s.Manifest.Content)==0||len(s.Manifest.Content)>2*1024*1024{return s,errors.New("manifest snapshot does not match the selected ROM base or size policy")}
	manifestHash:=sha256.Sum256([]byte(s.Manifest.Content));if hex.EncodeToString(manifestHash[:])!=s.Manifest.SHA256{return s,errors.New("embedded manifest content digest mismatch")}
	if len(s.ManifestFiles)==0||len(s.ManifestFiles)>10{return s,errors.New("manifest file snapshot must contain between 1 and 10 files")}
	manifestRootFound:=false
	manifestBytes:=0
	previousManifestPath:=""
	for _,file:=range s.ManifestFiles{
		if !safeRelativePath(file.Path)||file.Path==""||(file.Path!="default.xml"&&file.Path!="snippets/crdroid.xml"&&file.Path!="snippets/lineage.xml")||!digestPattern.MatchString(file.SHA256)||len(file.Content)==0{return s,errors.New("immutable manifest file identity is invalid")}
		if previousManifestPath!=""&&previousManifestPath>=file.Path{return s,errors.New("manifest files must be unique and sorted by path")}
		previousManifestPath=file.Path
		manifestBytes+=len(file.Content)
		if manifestBytes>2*1024*1024{return s,errors.New("combined manifest file snapshot exceeds 2 MiB")}
		digest:=sha256.Sum256([]byte(file.Content))
		if hex.EncodeToString(digest[:])!=file.SHA256{return s,fmt.Errorf("manifest file digest mismatch: %s",file.Path)}
		if file.Path==s.Manifest.Path{
			manifestRootFound=true
			if file.Content!=s.Manifest.Content||file.SHA256!=s.Manifest.SHA256{return s,errors.New("root manifest file differs from the validated manifest snapshot")}
		}
	}
	if !manifestRootFound{return s,errors.New("manifest file snapshot omits the selected root manifest")}
	if err:=validateManifestFileGraph(s.Manifest.Path,s.ManifestFiles);err!=nil{return s,err}
	if len(s.ManifestProjects)==0||len(s.ManifestProjects)>2000{return s,errors.New("manifest project lock must contain between 1 and 2000 projects")}
	previousPath:=""
	for _,project:=range s.ManifestProjects{
		if !safeRelativePath(project.Path)||project.Path==""||project.Name==""||len(project.Name)>512||!commitPattern.MatchString(project.Revision)||!validManifestRepositoryURL(project.RepositoryURL){return s,errors.New("immutable manifest project identity is invalid")}
		if previousPath!=""&&previousPath>=project.Path{return s,errors.New("immutable manifest projects must be unique and sorted by path")}
		previousPath=project.Path
	}
	if len(s.SourceInputs)>100{return s,errors.New("too many pinned source inputs")}
	for _,src:=range s.SourceInputs{if (src.SourceKind!="device"&&src.SourceKind!="kernel"&&src.SourceKind!="vendor")||!commitPattern.MatchString(src.CommitSHA)||!validGitHubURL(src.RepositoryURL)||!validGitRef(src.Branch)||!safeRelativePath(src.SourcePath){return s,errors.New("pinned source identity is invalid")}}
	if !commitPattern.MatchString(s.DeviceTree.CommitSHA)||!validGitHubURL(s.DeviceTree.RepositoryURL)||!validGitRef(s.DeviceTree.Branch)||!safeRelativePath(s.DeviceTree.SourcePath){return s,errors.New("device tree source identity is invalid")}
	return s,nil
}

func validGitRef(value string)bool{
	if !branchPattern.MatchString(value)||strings.Contains(value,"..")||strings.Contains(value,"//")||strings.Contains(value,"@{")||strings.HasSuffix(value,"/")||strings.HasSuffix(value,"."){return false}
	for _,part:=range strings.Split(value,"/"){if strings.HasSuffix(part,".lock"){return false}}
	return true
}
func safeRelativePath(value string)bool{
	if value==""{return true}
	if len(value)>512||strings.HasPrefix(value,"/")||strings.Contains(value,"\\")||path.Clean(value)!=value||value=="."||value==".."||strings.HasPrefix(value,"../"){return false}
	for _,r:=range value{if r<0x20||r==0x7f{return false}}
	return true
}
func validManifestRepositoryURL(value string)bool{
	u,err:=url.Parse(value);if err!=nil||u.Scheme!="https"||u.Host==""||u.User!=nil||u.RawQuery!=""||u.Fragment!=""{return false}
	switch strings.ToLower(u.Hostname()){case "github.com","android.googlesource.com","gitlab.com":return true;default:return false}
}
func validGitHubURL(value string)bool{
	u,err:=url.Parse(value);if err!=nil||u.Scheme!="https"||u.Host!="github.com"||u.User!=nil||u.RawQuery!=""||u.Fragment!=""{return false}
	parts:=strings.Split(strings.Trim(u.Path,"/"),"/")
	return len(parts)==2&&githubPartPattern.MatchString(parts[0])&&githubPartPattern.MatchString(parts[1])&&!strings.Contains(parts[0],"..")&&!strings.Contains(parts[1],"..")
}


func validateManifestFileGraph(root string, files []manifestFileSnapshot) error {
	byPath := make(map[string]manifestFileSnapshot, len(files))
	for _, file := range files { byPath[file.Path] = file }
	visited := make(map[string]bool, len(files))
	var visit func(string) error
	visit = func(name string) error {
		if visited[name] { return fmt.Errorf("manifest include cycle at %s", name) }
		file, ok := byPath[name]
		if !ok { return fmt.Errorf("manifest snapshot omits included file %s", name) }
		visited[name] = true
		var document struct {
			XMLName xml.Name `xml:"manifest"`
			Includes []struct { Name string `xml:"name,attr"` } `xml:"include"`
		}
		if err := xml.Unmarshal([]byte(file.Content), &document); err != nil || document.XMLName.Local != "manifest" {
			return fmt.Errorf("manifest snapshot contains invalid XML: %s", name)
		}
		for _, include := range document.Includes {
			if include.Name == "" || !safeRelativePath(include.Name) { return fmt.Errorf("manifest contains an unsafe include path in %s", name) }
			if err := visit(include.Name); err != nil { return err }
		}
		return nil
	}
	if err := visit(root); err != nil { return err }
	if len(visited) != len(files) { return errors.New("manifest snapshot contains files outside the selected include graph") }
	return nil
}
