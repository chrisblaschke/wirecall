// Package zdrverify proves wirecall's zero-data-retention properties from
// source, without building or running it. VerifyRepo parses every non-test
// .go file for every GOOS, including node_modules, and checks twelve rules.
// It skips only what the go command skips for ./... (names starting with
// "." or "_", and testdata), refuses imports of those directories, and
// refuses every symlink, since the build follows links the scan cannot.
//
//	R1  NoDeps           go.mod has no require/replace/tool/godebug; no go.work, go.sum, vendor/,
//	                     symlinks or imports of skipped directories
//	R2  NativeCode       no C/assembly/objects, import "C", unsafe, plugin or linkname/cgo directives
//	R3  SingleEgress     network and TLS packages only in internal/transport (MCP: loopback server only)
//	R4  DialChokepoint   inside transport, dials only in dialChecked/dialResolver; hardened literals
//	                     (Transport dials through dialHTTP; no zero-value Client or Transport)
//	R5  NoTelemetry      no analytics or crash-reporting hosts in any string
//	R6  OriginLedger     URL literals only in origins.go, nonEgress* declarations or ProjectURL;
//	                     docs/ORIGINS.lock must exist and list every engine origin
//	R7  NoExec           no subprocesses
//	R8  NoPersistence    file writes only in internal/output/file.go and internal/integrations/write.go;
//	                     os.Root only there and in internal/skillcheck, which may not call its writers
//	R9  EnvAllowlist     five literal variables, read only in internal/config/env.go
//	R10 EngineIsolation  engines import only contracts, htmlx, textx, other engines and pure stdlib
//	R11 Syscall          syscall only for TTY ioctls in internal/output/tty_*.go
//	R12 SessionBoundary  internal/transport imported only by internal/app/session.go
package zdrverify

import (
	"bufio"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Rule numbers are stable across releases; Violation.Invariant holds one.
const (
	NoDeps = iota + 1
	NativeCode
	SingleEgress
	DialChokepoint
	NoTelemetry
	OriginLedger
	NoExec
	NoPersistence
	EnvAllowlist
	EngineIsolation
	Syscall
	SessionBoundary
)

var ruleNames = [...]string{"", "NoDeps", "NativeCode", "SingleEgress", "DialChokepoint", "NoTelemetry", "OriginLedger",
	"NoExec", "NoPersistence", "EnvAllowlist", "EngineIsolation", "Syscall", "SessionBoundary"}

// Violation locates a policy failure without echoing source text.
type Violation struct {
	Invariant int
	File      string
	Line      int
	Message   string
}

func (v Violation) String() string {
	return fmt.Sprintf("%s:%d: R%d %s: %s", v.File, v.Line, v.Invariant, ruleNames[v.Invariant], v.Message)
}

// Report collects every violation found in one scan.
type Report struct {
	FilesScanned int
	Violations   []Violation
}

// OK is true when every rule passed.
func (r *Report) OK() bool { return len(r.Violations) == 0 }

func (r *Report) add(rule int, file string, line int, msg string) {
	r.Violations = append(r.Violations, Violation{rule, file, line, msg})
}

// Policy data. Paths are slash-separated and relative to the module root.
const (
	transportDir = "internal/transport/"
	mcpDir       = "internal/mcp/"
	enginesDir   = "internal/engines/"
	sessionFile  = "internal/app/session.go"
	envFile      = "internal/config/env.go"
	lockFile     = "docs/ORIGINS.lock"
)

var (
	persistFiles = []string{"internal/output/file.go", "internal/integrations/write.go"}
	rootDirs     = []string{"internal/skillcheck/"} // may open an os.Root, read-only
	rootOpeners  = []string{"OpenRoot", "OpenInRoot"}
	// os.Root methods that write; skillcheck reads through FS() and Open.
	rootWriters = []string{"Create", "OpenFile", "WriteFile", "Mkdir", "MkdirAll", "Remove", "RemoveAll", "Rename",
		"Symlink", "Link", "Chmod", "Chown", "Lchown", "Chtimes"}
	envVars    = []string{"GITHUB_TOKEN", "SEC_EDGAR_USER_AGENT", "WIRECALL_SEARCH_URL", "NO_COLOR", "TERM"}
	nativeExts = strings.Fields(".s .S .c .h .cc .cpp .cxx .hh .hpp .m .f .F .for .f90 .syso .cgo .swig .swigcxx")
	dialFuncs  = []string{"dialChecked", "dialResolver"}

	osPersist = []string{"Create", "CreateTemp", "OpenFile", "WriteFile", "Mkdir", "MkdirAll", "MkdirTemp", "Rename",
		"Remove", "RemoveAll", "Symlink", "Link", "Chmod", "Chown", "Lchown", "Chtimes", "Truncate",
		"UserCacheDir", "UserConfigDir", "UserHomeDir", "CopyFS"}
	osEnvBanned  = []string{"Environ", "ExpandEnv", "Setenv", "Unsetenv", "Clearenv"}
	execSyscalls = []string{"Exec", "ForkExec", "StartProcess"}
	// Engines are pure functions of their input and Net: no files, process
	// state or I/O of their own. Anything not listed here is refused.
	engineLocal  = []string{"internal/contracts", "internal/htmlx", "internal/textx"}
	engineStdlib = strings.Fields(`bufio bytes cmp context crypto/md5 crypto/sha1 crypto/sha256 crypto/sha512 embed
		encoding/base32 encoding/base64 encoding/binary encoding/csv encoding/hex encoding/json encoding/xml errors fmt
		hash hash/crc32 hash/fnv html io iter maps math math/big math/bits mime net/mail net/url path reflect regexp
		slices sort strconv strings sync sync/atomic text/template/parse time unicode unicode/utf16 unicode/utf8`)
	ttySyscalls = strings.Fields(`SYS_IOCTL Syscall Termios Errno EINTR TCGETS TCSETS TIOCGETA TIOCSETA TIOCGWINSZ
		SIGWINCH SIGTERM SIGHUP SIGINT Signal BRKINT ICRNL INPCK ISTRIP IXON OPOST ECHO ICANON ISIG IEXTEN CS8 CSIZE PARENB VMIN VTIME`)
	smtpBanned = []string{"Data", "Verify", "Auth", "StartTLS", "SendMail"}
	httpBanned = []string{"Get", "Head", "Post", "PostForm", "DefaultClient", "DefaultTransport", "ProxyFromEnvironment", "ProxyURL"}
	tlsBanned  = []string{"VersionSSL30", "VersionTLS10", "VersionTLS11"}
	// Hosts used only as XML/JSON namespaces or reserved for documentation.
	namespaceHosts = []string{"w3.org", "www.w3.org", "schema.org", "json-schema.org", "purl.org", "xmlns.com", "ogp.me",
		"sitemaps.org", "www.sitemaps.org", "example.com", "example.org", "example.net"}
)

// Telemetry and analytics hosts, kept in fragments so this file passes its
// own R5 scan without an exemption.
var telemetryHosts = func() []string {
	var out []string
	for _, h := range strings.Fields(`post|hog segment|.io segment|.com mix|panel ampli|tude sentry|.io ingest.sen|try
		google-ana|lytics googletag|manager double|click hot|jar full|story heap|analytics heap|.io log|rocket
		datadog|hq.com new|relic nr-|data.net bug|snag roll|bar.com honey|comb.io plaus|ible.io umami|.is stat|sig
		launch|darkly optimi|zely clar|ity.ms rudder|stack keen|.io app-mea|surement crash|lytics app|center.ms
		telemetry|.mozilla vercel-ins|ights`) {
		out = append(out, strings.ReplaceAll(h, "|", ""))
	}
	return out
}()

// VerifyRepo scans the module at root. Policy failures populate Violations;
// an incomplete scan returns an error.
func VerifyRepo(root string) (*Report, error) {
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	r := new(Report)
	module, err := r.checkModule(root)
	if err != nil {
		return nil, err
	}
	lock, err := r.readLock(root)
	if err != nil {
		return nil, err
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		name := d.Name()
		if d.IsDir() {
			switch {
			case p == root:
			case name == "vendor":
				r.add(NoDeps, rel, 0, "vendor directory")
				return filepath.SkipDir
			case skippedDir(name):
				return filepath.SkipDir
			}
			return nil
		}
		// WalkDir never follows a link but the go command does, so a link
		// could pull unscanned code into the build.
		if d.Type()&fs.ModeSymlink != 0 {
			r.add(NoDeps, rel, 0, "symlink; the build would follow it but the verifier cannot")
			return nil
		}
		if slices.Contains(nativeExts, filepath.Ext(name)) {
			r.add(NativeCode, rel, 0, "native source or object file")
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, p, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		r.FilesScanned++
		(&fileCheck{r: r, path: rel, fset: fset, file: file, module: module, lock: lock}).run()
		return nil
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// checkModule enforces R1 on go.mod, go.work and go.sum and returns the
// module path.
func (r *Report) checkModule(root string) (string, error) {
	f, err := os.Open(filepath.Join(root, "go.mod"))
	if err != nil {
		return "", err
	}
	defer f.Close()
	module := ""
	lines := bufio.NewScanner(f)
	inBlock := false
	for n := 1; lines.Scan(); n++ {
		code, _, _ := strings.Cut(lines.Text(), "//")
		code = strings.TrimSpace(code)
		if inBlock {
			inBlock = code != ")"
			continue
		}
		inBlock = strings.HasSuffix(code, "(")
		fields := strings.Fields(strings.TrimSuffix(code, "("))
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "module":
			if len(fields) > 1 {
				module, _ = strconv.Unquote(fields[1])
				if module == "" {
					module = fields[1]
				}
			}
		case "require", "replace", "tool", "godebug":
			r.add(NoDeps, "go.mod", n, fields[0]+" directive")
		}
	}
	if err := lines.Err(); err != nil {
		return "", err
	}
	if module == "" {
		return "", fmt.Errorf("go.mod: no module directive")
	}
	if _, err := os.Stat(filepath.Join(root, "go.work")); err == nil {
		r.add(NoDeps, "go.work", 0, "workspace file")
	}
	if fi, err := os.Stat(filepath.Join(root, "go.sum")); err == nil && fi.Size() > 0 {
		r.add(NoDeps, "go.sum", 0, "non-empty go.sum implies dependencies")
	}
	return module, nil
}

// skippedDir matches the directories the go command ignores for ./...:
// names starting with "." or "_", and testdata.
func skippedDir(name string) bool {
	return name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}

// readLock returns the origins listed in docs/ORIGINS.lock. A missing lock
// is an R6 violation, and every engine origin is then unlisted.
func (r *Report) readLock(root string) (map[string]bool, error) {
	lock := map[string]bool{}
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(lockFile)))
	if os.IsNotExist(err) {
		r.add(OriginLedger, lockFile, 0, "missing; generate it with wirecall verify --origins")
		return lock, nil
	}
	if err != nil {
		return nil, err
	}
	for _, field := range strings.FieldsFunc(string(data), func(c rune) bool { return strings.ContainsRune(" \t\r\n\",[]", c) }) {
		if strings.HasPrefix(field, "https://") || strings.HasPrefix(field, "http://") {
			lock[field] = true
		}
	}
	return lock, nil
}

type fileCheck struct {
	r       *Report
	path    string
	fset    *token.FileSet
	file    *ast.File
	module  string
	lock    map[string]bool
	aliases map[string]string // local name -> import path, for allowed imports
}

func (c *fileCheck) fail(n ast.Node, rule int, msg string) {
	c.r.add(rule, c.path, c.fset.PositionFor(n.Pos(), false).Line, msg)
}

func (c *fileCheck) in(dir string) bool { return strings.HasPrefix(c.path, dir) }

func (c *fileCheck) run() {
	c.directives()
	c.imports()
	ast.PreorderStack(c.file, nil, func(n ast.Node, stack []ast.Node) bool {
		switch n := n.(type) {
		case *ast.ImportSpec:
			return false
		case *ast.BasicLit, *ast.BinaryExpr:
			if s, ok := literalString(n.(ast.Expr)); ok {
				c.literal(n, s, stack)
				return false
			}
		case *ast.SelectorExpr:
			c.selector(n, stack)
		case *ast.CompositeLit:
			c.composite(n)
		case *ast.CallExpr:
			if id, ok := ast.Unparen(n.Fun).(*ast.Ident); ok && id.Name == "new" && len(n.Args) == 1 {
				if t := c.httpType(n.Args[0]); t != "" {
					c.fail(n, DialChokepoint, "new(http."+t+") skips the hardened literal")
				}
			}
		case *ast.ValueSpec:
			if n.Type != nil && len(n.Values) == 0 {
				if t := c.httpType(n.Type); t != "" {
					c.fail(n, DialChokepoint, "zero-value http."+t+" dials without dialChecked")
				}
			}
		case *ast.Field:
			if t := c.httpType(n.Type); t != "" {
				c.fail(n, DialChokepoint, "http."+t+" field by value starts as a zero value; use a pointer")
			}
		case *ast.KeyValueExpr:
			if id, ok := n.Key.(*ast.Ident); ok && id.Name == "InsecureSkipVerify" {
				c.fail(n, DialChokepoint, "InsecureSkipVerify")
			}
		}
		return true
	})
}

// directives covers R1 //go:debug and R2 linkname/cgo/wasm directives.
func (c *fileCheck) directives() {
	for _, g := range c.file.Comments {
		for _, cm := range g.List {
			switch {
			case strings.HasPrefix(cm.Text, "//go:debug"):
				c.fail(cm, NoDeps, "//go:debug directive")
			case strings.HasPrefix(cm.Text, "//go:linkname"), strings.HasPrefix(cm.Text, "//go:cgo_"),
				strings.HasPrefix(cm.Text, "//go:wasmimport"), strings.HasPrefix(cm.Text, "//go:wasmexport"):
				c.fail(cm, NativeCode, strings.Fields(cm.Text)[0]+" directive")
			}
		}
	}
}

func (c *fileCheck) imports() {
	c.aliases = map[string]string{}
	transport := c.in(transportDir)
	for _, spec := range c.file.Imports {
		pkg, _ := strconv.Unquote(spec.Path.Value)
		local := strings.TrimPrefix(pkg, c.module+"/")
		name := path.Base(pkg)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name == "." {
			c.fail(spec, SingleEgress, "dot import of "+pkg+" hides calls from the verifier")
			continue
		}
		rule, ok := 0, true
		switch {
		case pkg == "C", pkg == "unsafe", pkg == "plugin":
			rule, ok = NativeCode, false
		case pkg == "log/syslog", pkg == "expvar", pkg == "net/http/pprof", pkg == "net/http/cookiejar":
			rule, ok = SingleEgress, false
		case pkg == "net/url", pkg == "net/mail":
		case pkg == "net", strings.HasPrefix(pkg, "net/"), pkg == "crypto/tls", pkg == "crypto/x509":
			rule = SingleEgress
			ok = transport || (c.in(mcpDir) && (pkg == "net" || pkg == "net/http"))
		case pkg == "os/exec":
			rule, ok = NoExec, false
		case pkg == "syscall":
			rule = Syscall
			ok = c.in("internal/output/tty_") && !strings.Contains(c.path[len("internal/output/"):], "/")
		case local == "internal/transport" || strings.HasPrefix(local, "internal/transport/"):
			rule, ok = SessionBoundary, c.path == sessionFile || transport
		case local != pkg && slices.ContainsFunc(strings.Split(local, "/"), skippedDir):
			rule, ok = NoDeps, false // compiles, but the verifier never scanned it
		}
		if ok && c.in(enginesDir) && !engineImport(pkg, local) {
			rule, ok = EngineIsolation, false
		}
		if !ok {
			c.fail(spec, rule, "import of "+pkg)
			continue
		}
		if name != "_" {
			c.aliases[name] = pkg
		}
	}
}

// engineImport reports whether an engine may import pkg (local is pkg
// without the module prefix, or pkg itself outside the module).
func engineImport(pkg, local string) bool {
	if local != pkg {
		return slices.Contains(engineLocal, local) || strings.HasPrefix(local, strings.TrimSuffix(enginesDir, "/")+"/")
	}
	return slices.Contains(engineStdlib, pkg)
}

// literal applies R5 and R6 to a (possibly concatenated) string constant.
func (c *fileCheck) literal(n ast.Node, s string, stack []ast.Node) {
	lower := strings.ToLower(s)
	for _, h := range telemetryHosts {
		if strings.Contains(lower, h) {
			c.fail(n, NoTelemetry, "telemetry host "+h)
			return
		}
	}
	for _, scheme := range []string{"https://", "http://"} {
		for rest := lower; ; {
			i := strings.Index(rest, scheme)
			if i < 0 {
				break
			}
			rest = rest[i+len(scheme):]
			host := rest[:strings.IndexFunc(rest+"/", func(r rune) bool { return strings.ContainsRune("/?#:\"' <>\\`)", r) })]
			if msg := c.urlAllowed(scheme, host, stack); msg != "" {
				c.fail(n, OriginLedger, msg)
				return
			}
		}
	}
}

func (c *fileCheck) urlAllowed(scheme, host string, stack []ast.Node) string {
	switch {
	case host == "", strings.HasPrefix(host, "%"), strings.HasPrefix(host, "{"), strings.HasPrefix(host, "["),
		host == "localhost", strings.HasPrefix(host, "127."), slices.Contains(namespaceHosts, host),
		strings.HasSuffix(host, ".example"), strings.HasSuffix(host, ".invalid"), strings.HasSuffix(host, ".test"):
		return ""
	}
	if path.Base(c.path) == "origins.go" {
		if c.in(enginesDir) && !c.lock[scheme+host] {
			return scheme + host + " is not in " + lockFile
		}
		return ""
	}
	for _, n := range stack {
		if vs, ok := n.(*ast.ValueSpec); ok {
			for _, id := range vs.Names {
				if strings.HasPrefix(id.Name, "nonEgress") || (id.Name == "ProjectURL" && c.in("internal/contracts/")) {
					return ""
				}
			}
		}
	}
	return "URL literal for " + host + " outside origins.go"
}

func (c *fileCheck) selector(n *ast.SelectorExpr, stack []ast.Node) {
	name := n.Sel.Name
	transport := c.in(transportDir)
	if transport {
		switch {
		case slices.Contains(smtpBanned, name):
			c.fail(n, DialChokepoint, "SMTP command or helper "+name)
		case (strings.HasPrefix(name, "Dial") && name != "Dialer") || strings.HasPrefix(name, "Listen"):
			if !slices.Contains(dialFuncs, enclosingFunc(stack)) {
				c.fail(n, DialChokepoint, name+" outside dialChecked/dialResolver")
			}
		}
	}
	if name == "InsecureSkipVerify" {
		c.fail(n, DialChokepoint, "InsecureSkipVerify")
	}
	if c.in(mcpDir) && (name == "ListenAndServe" || name == "ListenAndServeTLS") {
		c.fail(n, SingleEgress, "MCP must serve an explicit loopback listener")
	}
	call := directCall(n, stack)
	id, ok := ast.Unparen(n.X).(*ast.Ident)
	pkg := ""
	if ok {
		pkg = c.aliases[id.Name]
	}
	// Methods cannot be resolved without type checking, so any call to an
	// os.Root writer name on a non-package value is refused outside the
	// writer files. No other type in the repository uses these names.
	if pkg == "" && slices.Contains(rootWriters, n.Sel.Name) && !slices.Contains(persistFiles, c.path) &&
		(call != nil || (name != "Link" && name != "Remove")) {
		c.fail(n, NoPersistence, "possible os.Root write method "+name)
	}
	if !ok {
		return
	}
	switch pkg {
	case "os":
		switch {
		case name == "StartProcess":
			c.fail(n, NoExec, "os.StartProcess")
		case slices.Contains(rootOpeners, name):
			if !slices.Contains(persistFiles, c.path) && !slices.ContainsFunc(rootDirs, c.in) {
				c.fail(n, NoPersistence, "os."+name+" outside the writer files and "+rootDirs[0])
			}
		case slices.Contains(osPersist, name) && !slices.Contains(persistFiles, c.path):
			c.fail(n, NoPersistence, "os."+name)
		case slices.Contains(osEnvBanned, name):
			c.fail(n, EnvAllowlist, "os."+name)
		case name == "Getenv" || name == "LookupEnv":
			if c.path != envFile || call == nil || len(call.Args) != 1 || !envLiteral(call.Args[0]) {
				c.fail(n, EnvAllowlist, "os."+name+" outside "+envFile+" or with a non-allowlisted name")
			}
		}
	case "io/ioutil":
		if (name == "WriteFile" || name == "TempFile" || name == "TempDir") && !slices.Contains(persistFiles, c.path) {
			c.fail(n, NoPersistence, "ioutil."+name)
		}
	case "log":
		if name == "SetOutput" && !slices.Contains(persistFiles, c.path) {
			c.fail(n, NoPersistence, "log.SetOutput")
		}
	case "syscall":
		switch {
		case slices.Contains(execSyscalls, name):
			c.fail(n, NoExec, "syscall."+name)
		case !slices.Contains(ttySyscalls, name):
			c.fail(n, Syscall, "syscall."+name)
		case name == "Syscall" && !ioctlCall(id.Name, call):
			c.fail(n, Syscall, "syscall.Syscall must be a direct SYS_IOCTL call")
		}
	case "net":
		switch {
		case transport && (name == "DefaultResolver" || strings.HasPrefix(name, "Lookup")):
			c.fail(n, DialChokepoint, "net."+name+" bypasses the session resolver")
		case !transport && !netServerUse(name, call):
			c.fail(n, SingleEgress, "MCP may use net only for a literal loopback listener, not net."+name)
		}
	case "net/http":
		switch {
		case transport && slices.Contains(httpBanned, name):
			c.fail(n, DialChokepoint, "http."+name+" bypasses the session client")
		case !transport && !httpServerUse(name):
			c.fail(n, SingleEgress, "MCP may use net/http only to serve, not http."+name)
		}
	case "crypto/tls":
		if transport && slices.Contains(tlsBanned, name) {
			c.fail(n, DialChokepoint, "tls."+name+" is below TLS 1.2")
		}
	}
}

// composite enforces hardened http.Transport, http.Client, net.Resolver
// and tls.Config literals.
func (c *fileCheck) composite(n *ast.CompositeLit) {
	sel, ok := n.Type.(*ast.SelectorExpr)
	if !ok {
		return
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return
	}
	keys := map[string]ast.Expr{}
	for _, e := range n.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok {
				keys[k.Name] = kv.Value
			}
		}
	}
	switch c.aliases[id.Name] + "." + sel.Sel.Name {
	case "net/http.Transport":
		if v, ok := keys["Proxy"]; !ok || !isIdent(v, "nil") {
			c.fail(n, DialChokepoint, "http.Transport needs Proxy: nil")
		}
		if _, ok := keys["TLSClientConfig"]; !ok {
			c.fail(n, DialChokepoint, "http.Transport needs TLSClientConfig with MinVersion TLS 1.2+")
		}
		if v, ok := keys["DialContext"]; !ok || !isIdent(v, "dialHTTP") {
			c.fail(n, DialChokepoint, "http.Transport needs DialContext: dialHTTP")
		}
		for _, k := range []string{"Dial", "DialTLS", "DialTLSContext"} {
			if _, ok := keys[k]; ok {
				c.fail(n, DialChokepoint, "http.Transport must not set "+k)
			}
		}
	case "net/http.Client":
		if _, ok := keys["Jar"]; ok {
			c.fail(n, DialChokepoint, "http.Client must not have a cookie jar")
		}
		if v, ok := keys["Transport"]; (!ok || isIdent(v, "nil")) && c.in(transportDir) {
			c.fail(n, DialChokepoint, "http.Client needs an explicit non-nil Transport (nil uses DefaultTransport)")
		}
	case "crypto/tls.Config":
		v, ok := keys["MinVersion"].(*ast.SelectorExpr)
		if !ok || (v.Sel.Name != "VersionTLS12" && v.Sel.Name != "VersionTLS13") {
			c.fail(n, DialChokepoint, "tls.Config needs MinVersion tls.VersionTLS12 or newer")
		}
	case "net.Resolver":
		dial := keys["Dial"]
		if v, ok := keys["PreferGo"]; !ok || !isIdent(v, "true") || dial == nil || !isIdent(dial, "dialResolver") {
			c.fail(n, DialChokepoint, "net.Resolver needs PreferGo: true and Dial: dialResolver")
		}
	}
}

// httpType names an http.Transport or http.Client type expression.
// Outside transport R3 already refuses both types.
func (c *fileCheck) httpType(e ast.Expr) string {
	sel, ok := ast.Unparen(e).(*ast.SelectorExpr)
	if !ok || !c.in(transportDir) {
		return ""
	}
	id, ok := sel.X.(*ast.Ident)
	if ok && c.aliases[id.Name] == "net/http" && (sel.Sel.Name == "Transport" || sel.Sel.Name == "Client") {
		return sel.Sel.Name
	}
	return ""
}

// isIdent matches an identifier or the final name of a selector.
func isIdent(e ast.Expr, name string) bool {
	switch e := ast.Unparen(e).(type) {
	case *ast.Ident:
		return e.Name == name
	case *ast.SelectorExpr:
		return e.Sel.Name == name
	}
	return false
}

func enclosingFunc(stack []ast.Node) string {
	for i := len(stack) - 1; i >= 0; i-- {
		if fd, ok := stack[i].(*ast.FuncDecl); ok {
			return fd.Name.Name
		}
	}
	return ""
}

// directCall returns the call whose function is sel, distinguishing a
// checked call from an unchecked function value.
func directCall(sel *ast.SelectorExpr, stack []ast.Node) *ast.CallExpr {
	for i := len(stack) - 1; i >= 0; i-- {
		if _, ok := stack[i].(*ast.ParenExpr); ok {
			continue
		}
		if call, ok := stack[i].(*ast.CallExpr); ok && ast.Unparen(call.Fun) == sel {
			return call
		}
		break
	}
	return nil
}

func envLiteral(e ast.Expr) bool {
	s, ok := literalString(e)
	return ok && slices.Contains(envVars, s)
}

// literalString evaluates quoted, raw and concatenated string literals.
func literalString(expr ast.Expr) (string, bool) {
	switch e := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			s, err := strconv.Unquote(e.Value)
			return s, err == nil
		}
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			if a, ok := literalString(e.X); ok {
				b, ok := literalString(e.Y)
				return a + b, ok
			}
		}
	}
	return "", false
}

func ioctlCall(alias string, call *ast.CallExpr) bool {
	if call == nil || len(call.Args) != 4 {
		return false
	}
	trap, ok := ast.Unparen(call.Args[0]).(*ast.SelectorExpr)
	if !ok || trap.Sel.Name != "SYS_IOCTL" {
		return false
	}
	id, ok := ast.Unparen(trap.X).(*ast.Ident)
	return ok && id.Name == alias
}

// netServerUse allows the listener types and a literal loopback net.Listen.
func netServerUse(name string, call *ast.CallExpr) bool {
	switch name {
	case "Listener", "Conn", "Addr", "ErrClosed":
		return true
	case "Listen":
		if call == nil || len(call.Args) != 2 {
			return false
		}
		network, _ := literalString(call.Args[0])
		addr, _ := literalString(call.Args[1])
		return (network == "tcp" || network == "tcp4" || network == "tcp6") && loopbackAddress(addr)
	}
	return false
}

// httpServerUse restricts selectors, including types and function values,
// to the HTTP server API.
func httpServerUse(name string) bool {
	switch name {
	case "Server", "ErrServerClosed", "Serve", "ServeMux", "NewServeMux", "Handler", "HandlerFunc", "Handle",
		"HandleFunc", "Request", "ResponseWriter", "Header", "Flusher", "ResponseController", "NewResponseController",
		"Error", "NotFound", "MaxBytesReader", "MaxBytesHandler", "TimeoutHandler", "DetectContentType":
		return true
	}
	return strings.HasPrefix(name, "Status") || strings.HasPrefix(name, "Method")
}

func loopbackAddress(addr string) bool {
	sep := strings.LastIndexByte(addr, ':')
	if sep < 0 {
		return false
	}
	if _, err := strconv.ParseUint(addr[sep+1:], 10, 16); err != nil {
		return false
	}
	host := addr[:sep]
	if host == "[::1]" {
		return true
	}
	parts := strings.Split(host, ".")
	if len(parts) != 4 || parts[0] != "127" {
		return false
	}
	for _, part := range parts[1:] {
		n, err := strconv.ParseUint(part, 10, 8)
		if err != nil || strconv.Itoa(int(n)) != part {
			return false
		}
	}
	return true
}
