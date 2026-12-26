package server

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var langs = []string{"en", "es", "it", "pt", "de"}

type catalogFile struct{ UI, Server map[string]string }

func readCatalog(t *testing.T, lang string) catalogFile {
	t.Helper()
	b, err := webFS.ReadFile("web/lang/" + lang + ".js")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSpace(string(b))
	s, ok1 := strings.CutPrefix(s, "loadCatalog(")
	s, ok2 := strings.CutSuffix(s, ");")
	var c catalogFile
	if err := json.Unmarshal([]byte(s), &c); err != nil || !ok1 || !ok2 {
		t.Fatalf("lang/%s.js illisible : %v", lang, err)
	}
	return c
}

// uiTexts relève les textes T`…` de app.js, sous la forme utilisée par lang.js : {0}, {1}…
func uiTexts(t *testing.T) map[string]bool {
	b, err := webFS.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src, out := string(b), map[string]bool{}
	var template func(i int, keep bool) int
	template = func(i int, keep bool) int {
		var key strings.Builder
		for n := 0; src[i] != '`'; {
			switch {
			case strings.HasPrefix(src[i:], `\n`):
				key.WriteByte('\n')
				i += 2
			case strings.HasPrefix(src[i:], "${"):
				key.WriteString("{" + strconv.Itoa(n) + "}")
				n++
				i += 2
				for depth := 1; depth > 0; i++ {
					switch src[i] {
					case '{':
						depth++
					case '}':
						depth--
					case '`':
						i = template(i+1, src[i-1] == 'T')
					}
				}
			default:
				key.WriteByte(src[i])
				i++
			}
		}
		if keep {
			out[key.String()] = true
		}
		return i
	}
	for _, m := range regexp.MustCompile("\\bT`").FindAllStringIndex(src, -1) {
		template(m[1], true)
	}
	return out
}

var verb = regexp.MustCompile(`%[a-z]`)

func messageKey(s string) string {
	n := -1
	return verb.ReplaceAllStringFunc(s, func(string) string { n++; return "{" + strconv.Itoa(n) + "}" })
}

// Messages vus seulement en ligne de commande ou dans le journal du système.
var notShown = []string{
	"clé maîtresse", "base %s illisible", "agent non enrôlé", "agent.json", "le serveur a répondu", "l'empreinte ne correspond pas",
	"--server doit", "cette machine garde son adresse", "cet agent est déjà enrôlé", "SSL Discovery : ", "Certmanager", "la source %q existe à la fois",
	"agent inconnu ou révoqué", "trop d'actions avec cette clé API", "agent révoqué", "cette machine est une copie", "Dans Certmanager, « Ajouter", "passage sans ticket", "nom ou système invalide", "code d'enrôlement invalide", "un serveur nommé",
	"redémarrage pour changer de version", "<%d>1 ", "M%d", "%s : contenu modifié", "%s : fichier inattendu", "fichier en trop", "integrity_check", "clé relevée", "réglage modifié pendant la sauvegarde",
	"autorité du serveur", "changement refusé", "connexion au serveur non vérifiée", "le certificat reçu n'est pas une autorité", "aucun certificat présenté",
	"réponse du serveur incomplète", "trop d'autorités reçues", "--ca-sha256 est", "%w. Si cette machine", "remplacement interrompu", "accès suspendu depuis", "code invalide ou expiré",
	"autoriser toute la machine", "%s : indiquez le chemin complet", "%s n'est pas un dossier", "conteneur arrêté", "conteneur inconnu de Docker",
	"bytes ", "curl", "linux", "-----", "Install-WindowsFeature",
}

// serverTexts relève dans le code Go les messages que l'interface peut afficher.
func serverTexts(t *testing.T) map[string]bool {
	files, _ := filepath.Glob("*.go")
	for _, p := range []string{"../pki/*.go", "../discover/*.go", "../agent/*.go", "../updater/*.go"} {
		more, _ := filepath.Glob(p)
		files = append(files, more...)
	}
	calls := []string{"bad", "event", "eventBy", "success", "New", "Errorf", "Sprintf", "append", "fail"}
	out := map[string]bool{}
	add := func(n ast.Node) {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return
		}
		s, _ := strconv.Unquote(lit.Value)
		words := verb.ReplaceAllString(s, "")
		if regexp.MustCompile(`\pL{3}.* `).MatchString(words) && !slices.ContainsFunc(notShown, func(p string) bool { return strings.HasPrefix(s, p) }) {
			out[messageKey(s)] = true
		}
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "config.go" || f == "database.go" || f == "mcp.go" || f == "native.go" || strings.HasPrefix(f, "restore") || f == "../updater/copy.go" || f == "../updater/install.go" { // messages de démarrage, en console, ou réponses aux IA
			continue
		}
		tree, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(tree, func(n ast.Node) bool {
			var name string
			var args []ast.Expr
			switch x := n.(type) {
			case *ast.CallExpr:
				args = x.Args
				switch f := x.Fun.(type) {
				case *ast.Ident:
					name = f.Name
				case *ast.SelectorExpr:
					name = f.Sel.Name
				}
			case *ast.CompositeLit:
				if id, ok := x.Type.(*ast.Ident); ok && id.Name == "httpError" {
					name, args = "bad", x.Elts
				}
			case *ast.ReturnStmt:
				name, args = "bad", x.Results
			}
			if slices.Contains(calls, name) {
				for _, a := range args {
					add(a)
				}
			}
			return true
		})
	}
	return out
}

func missing(want, have map[string]bool) []string {
	var out []string
	for k := range want {
		if !have[k] {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func set(m map[string]string) map[string]bool {
	out := map[string]bool{}
	for k := range maps.Keys(m) {
		out[k] = true
	}
	return out
}

// Chaque langue doit couvrir tous les textes de l'interface et tous les messages du serveur.
func TestTranslations(t *testing.T) {
	ui, server := uiTexts(t), serverTexts(t)
	if len(ui) < 300 || len(server) < 150 {
		t.Fatalf("relevé incomplet : %d textes, %d messages", len(ui), len(server))
	}
	holes := regexp.MustCompile(`\{\d\}`)
	first := set(readCatalog(t, langs[0]).Server)
	for _, lang := range langs {
		c := readCatalog(t, lang)
		for _, k := range missing(ui, set(c.UI)) {
			t.Errorf("%s : texte non traduit : %q", lang, k)
		}
		for _, k := range missing(set(c.UI), ui) {
			t.Errorf("%s : texte absent de app.js : %q", lang, k)
		}
		for _, k := range missing(server, set(c.Server)) {
			t.Errorf("%s : message du serveur non traduit : %q", lang, k)
		}
		if a, b := missing(first, set(c.Server)), missing(set(c.Server), first); len(a)+len(b) > 0 {
			t.Errorf("%s : messages différents de %s : %q %q", lang, langs[0], a, b)
		}
		for _, m := range []map[string]string{c.UI, c.Server} {
			for k, v := range m {
				a, b := holes.FindAllString(k, -1), holes.FindAllString(v, -1)
				slices.Sort(a)
				slices.Sort(b)
				if strings.TrimSpace(v) == "" || !slices.Equal(a, b) {
					t.Errorf("%s : traduction incorrecte de %q : %q", lang, k, v)
				}
			}
		}
	}
}
