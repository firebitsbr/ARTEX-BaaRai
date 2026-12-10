package pqcscan

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

type signal struct {
	text string
	line int
}

// goSignals extracts stable, reviewable tokens from a Go file with the
// standard parser. It keeps import paths, qualified identifiers, string
// literals and key names, which is enough to point at the API or setting that
// a rule matches without re-implementing a full semantic analyser.
func goSignals(src []byte, filename string) ([]signal, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []signal
	seen := map[string]bool{}
	add := func(text string, pos token.Pos) {
		text = strings.TrimSpace(text)
		if text == "" || len(text) > 400 {
			return
		}
		line := fset.Position(pos).Line
		key := strconv.Itoa(line) + "\x00" + text
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, signal{text: text, line: line})
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ImportSpec:
			if x.Path != nil {
				v, _ := strconv.Unquote(x.Path.Value)
				add(v, x.Pos())
			}
		case *ast.SelectorExpr:
			if left := exprName(x.X); left != "" {
				add(left+"."+x.Sel.Name, x.Pos())
			} else {
				add(x.Sel.Name, x.Pos())
			}
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				if v, err := strconv.Unquote(x.Value); err == nil {
					add(v, x.Pos())
				}
			}
		case *ast.KeyValueExpr:
			if id, ok := x.Key.(*ast.Ident); ok {
				add(id.Name, x.Pos())
			}
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok {
				add(id.Name, x.Pos())
			}
		}
		return true
	})
	return out, nil
}

func exprName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if left := exprName(x.X); left != "" {
			return left + "." + x.Sel.Name
		}
		return x.Sel.Name
	case *ast.IndexExpr:
		return exprName(x.X)
	case *ast.IndexListExpr:
		return exprName(x.X)
	case *ast.ParenExpr:
		return exprName(x.X)
	default:
		return ""
	}
}

// textSignals keeps physical lines for non-Go files.
func textSignals(src []byte) []signal {
	lines := strings.Split(string(src), "\n")
	out := make([]signal, 0, len(lines))
	for i, line := range lines {
		out = append(out, signal{text: strings.TrimRight(line, "\r"), line: i + 1})
	}
	return out
}

func describeSignal(s signal) string { return fmt.Sprintf("%s:%d", "source", s.line) }
