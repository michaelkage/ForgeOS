package buildworker

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

type manifestXML struct {
	XMLName xml.Name `xml:"manifest"`
	Default struct { Remote string `xml:"remote,attr"` } `xml:"default"`
	Remotes []struct { Name string `xml:"name,attr"`; Fetch string `xml:"fetch,attr"` } `xml:"remote"`
	Projects []manifestProject `xml:"project"`
}
type manifestProject struct {
	Name string `xml:"name,attr"`
	Path string `xml:"path,attr"`
	Remote string `xml:"remote,attr"`
	Revision string `xml:"revision,attr"`
}
type pinnedProject struct {
	Name string `xml:"name,attr"`
	Path string `xml:"path,attr"`
	Remote string `xml:"remote,attr"`
	Revision string `xml:"revision,attr"`
}
type localManifest struct { XMLName xml.Name `xml:"manifest"`; Extends []pinnedProject `xml:"extend-project"` }
type pinnedSource struct { Kind string; URL string; SHA string; SourcePath string }

func normalizeRepoURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil { return "" }
	u.Path = strings.TrimSuffix(path.Clean(u.Path), ".git")
	return strings.ToLower(strings.TrimRight(u.String(), "/"))
}

func snapshotSources(s Snapshot) []pinnedSource {
	out := []pinnedSource{{Kind:"device", URL:s.DeviceTree.RepositoryURL, SHA:s.DeviceTree.CommitSHA, SourcePath:s.DeviceTree.SourcePath}}
	for _,v := range s.SourceInputs { out=append(out,pinnedSource{Kind:v.SourceKind,URL:v.RepositoryURL,SHA:v.CommitSHA,SourcePath:v.SourcePath}) }
	seen:=map[string]bool{};dedup:=make([]pinnedSource,0,len(out))
	for _,v:=range out { key:=normalizeRepoURL(v.URL)+"@"+v.SHA; if !seen[key] { seen[key]=true;dedup=append(dedup,v) } }
	return dedup
}

// pinManifest pins sources already represented by the selected ROM manifest.
// Sources absent from that manifest are returned for immutable checkout and
// overlay into their canonical Android source-tree location.
func pinManifest(content string, s Snapshot) ([]byte, []pinnedSource, error) {
	var m manifestXML
	d:=xml.NewDecoder(strings.NewReader(content));d.Strict=true
	if err:=d.Decode(&m);err!=nil{return nil,nil,fmt.Errorf("parse embedded Android repo manifest: %w",err)}
	if m.XMLName.Local!="manifest"{return nil,nil,errors.New("embedded Android repo manifest root must be manifest")}
	pinByPath:=make(map[string]pinnedProject,len(s.ManifestProjects));external:=make([]pinnedSource,0)
	for _,project:=range s.ManifestProjects{
		pinByPath[project.Path]=pinnedProject{Name:project.Name,Path:project.Path,Revision:project.Revision}
	}
	for _,src:=range snapshotSources(s){
		target:=normalizeRepoURL(src.URL);if target==""{return nil,nil,errors.New("pinned repository URL is invalid")}
		found:=false
		for _,project:=range s.ManifestProjects{
			if normalizeRepoURL(project.RepositoryURL)!=target{continue}
			if !safeRelativePath(project.Path){return nil,nil,fmt.Errorf("manifest project %s has an unsafe path",project.Name)}
			pinByPath[project.Path]=pinnedProject{Name:project.Name,Path:project.Path,Revision:src.SHA}
			found=true
		}
		if !found{external=append(external,src)}
	}
	pins:=make([]pinnedProject,0,len(pinByPath))
	for _,pin:=range pinByPath{pins=append(pins,pin)}
	sort.Slice(pins,func(i,j int)bool{return pins[i].Path<pins[j].Path})
	var out bytes.Buffer
	if len(pins)>0{
		enc:=xml.NewEncoder(&out);enc.Indent("","  ")
		if err:=enc.Encode(localManifest{Extends:pins});err!=nil{return nil,nil,err}
		if err:=enc.Flush();err!=nil{return nil,nil,err}
	}
	return out.Bytes(),external,nil
}

func installManifestSnapshot(workspace string, s Snapshot) error {
	if s.Manifest.Path == "" || !safeRelativePath(s.Manifest.Path) {
		return errors.New("selected manifest path is invalid")
	}
	manifestRoot := filepath.Join(workspace, ".repo", "manifests")
	for _, file := range s.ManifestFiles {
		if file.Path == "" || !safeRelativePath(file.Path) {
			return errors.New("manifest snapshot contains an unsafe path")
		}
		target := filepath.Join(manifestRoot, filepath.FromSlash(file.Path))
		rel, err := filepath.Rel(manifestRoot, target)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return errors.New("manifest snapshot path escapes the manifest repository")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return fmt.Errorf("create manifest directory: %w", err)
		}
		if err := os.WriteFile(target, []byte(file.Content), 0600); err != nil {
			return fmt.Errorf("write manifest snapshot %s: %w", file.Path, err)
		}
	}
	link := filepath.Join(workspace, ".repo", "manifest.xml")
	if err := os.Remove(link); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("replace selected repo manifest link: %w", err)
	}
	target := filepath.Join("manifests", filepath.FromSlash(s.Manifest.Path))
	if err := os.Symlink(target, link); err != nil {
		return fmt.Errorf("select immutable repo manifest: %w", err)
	}
	return nil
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