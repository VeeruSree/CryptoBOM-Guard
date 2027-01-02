use serde::Serialize;
use std::{env, fs, path::Path};
use tree_sitter::{Node, Parser};

#[derive(Debug, Serialize, PartialEq)]
struct Finding { file: String, line: usize, algorithm: String, severity: &'static str }

fn visit(node: Node, source: &[u8], file: &str, out: &mut Vec<Finding>) {
    if matches!(node.kind(), "call" | "call_expression") {
        if let Some(fun) = node.child_by_field_name("function") {
            let name = fun.utf8_text(source).unwrap_or("");
            let algorithm = match name {
                "hashlib.md5" | "md5.New" | "md5.Sum" | "MD5" => Some("MD5"),
                "hashlib.sha1" | "sha1.New" | "sha1.Sum" | "SHA1" => Some("SHA1"),
                _ => None,
            };
            if let Some(a) = algorithm {
                out.push(Finding { file: file.into(), line: node.start_position().row + 1, algorithm: a.into(), severity: "high" });
            }
        }
    }
    if node.kind() == "method_invocation" {
        let object = node.child_by_field_name("object").and_then(|n| n.utf8_text(source).ok());
        let name = node.child_by_field_name("name").and_then(|n| n.utf8_text(source).ok());
        if matches!(object, Some("MessageDigest" | "java.security.MessageDigest")) && name == Some("getInstance") {
            if let Some(args) = node.child_by_field_name("arguments") {
                let mut c = args.walk();
                if let Some(arg) = args.named_children(&mut c).next() {
                    let a = match arg.utf8_text(source).unwrap_or("") {
                        "\"MD5\"" => Some("MD5"),
                        "\"SHA-1\"" | "\"SHA1\"" => Some("SHA1"),
                        _ => None,
                    };
                    if let Some(a) = a { out.push(Finding { file: file.into(), line: node.start_position().row + 1, algorithm: a.into(), severity: "high" }); }
                };
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) { visit(child, source, file, out); }
}

fn scan(source: &str, file: &str) -> Result<Vec<Finding>, String> {
    let mut parser = Parser::new();
    let language = match Path::new(file).extension().and_then(|x| x.to_str()) {
        Some("go") => tree_sitter_go::LANGUAGE.into(),
        Some("java") => tree_sitter_java::LANGUAGE.into(),
        Some("cpp" | "cc" | "cxx" | "hpp") => tree_sitter_cpp::LANGUAGE.into(),
        Some("c" | "h") => tree_sitter_c::LANGUAGE.into(),
        _ => tree_sitter_python::LANGUAGE.into(),
    };
    parser.set_language(&language).map_err(|e| e.to_string())?;
    let tree = parser.parse(source, None).ok_or("parse failed")?;
    if tree.root_node().has_error() { return Err(format!("syntax error: {file}")); }
    let mut out = Vec::new();
    visit(tree.root_node(), source.as_bytes(), file, &mut out);
    Ok(out)
}

fn walk(path: &Path, out: &mut Vec<Finding>) -> Result<(), Box<dyn std::error::Error>> {
    if fs::symlink_metadata(path)?.file_type().is_symlink() { return Ok(()); }
    if path.is_dir() {
        let mut entries = fs::read_dir(path)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if matches!(entry.file_name().to_str(), Some(".git" | "target" | ".venv" | "node_modules")) { continue; }
            walk(&entry.path(), out)?;
        }
    } else if matches!(path.extension().and_then(|x| x.to_str()), Some("py" | "go" | "c" | "h" | "java" | "cpp" | "cc" | "cxx" | "hpp")) {
        out.extend(scan(&fs::read_to_string(path)?, &path.to_string_lossy())?);
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = env::args().nth(1).ok_or("usage: cryptobom-ast PATH")?;
    let mut findings = Vec::new();
    walk(Path::new(&path), &mut findings)?;
    println!("{}", serde_json::to_string_pretty(&findings)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_calls() {
        let f = scan("import hashlib\nhashlib.md5(b'x')\nhashlib.sha1(b'x')\n", "demo.py").unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].line, 2);
        assert_eq!(f[1].algorithm, "SHA1");
    }
    #[test]
    fn ignores_comments_strings_and_safe_hash() {
        assert!(scan("# hashlib.md5(b'x')\ns = 'hashlib.sha1()'\nhashlib.sha256(b'x')\n", "safe.py").unwrap().is_empty());
    }
    #[test]
    fn detects_go_and_c() {
        assert_eq!(scan("package demo\nfunc f() { md5.New() }\n", "demo.go").unwrap()[0].algorithm, "MD5");
        assert_eq!(scan("void f() { SHA1(0, 0, 0); }", "demo.c").unwrap()[0].algorithm, "SHA1");
        assert!(scan("void f() { /* MD5() */ }", "safe.c").unwrap().is_empty());
    }
    #[test]
    fn java_cpp() {
        assert_eq!(scan("class A { void f() { MessageDigest.getInstance(\"MD5\"); } }", "A.java").unwrap()[0].algorithm, "MD5");
        assert!(scan("class A { void f() { MessageDigest.getInstance(\"SHA-256\"); } }", "A.java").unwrap().is_empty());
        assert_eq!(scan("void f() { MD5(nullptr, 0, nullptr); }", "a.cpp").unwrap()[0].algorithm, "MD5");
    }
    #[test]
    fn rejects_invalid_syntax() { assert!(scan("def (", "bad.py").is_err()); }
}
