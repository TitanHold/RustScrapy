#![forbid(unsafe_code)]
//! Opaque-box CLI integration tests executing the compiled `rustscrapy` binary.

use std::io::Write;
use std::process::{Command, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rustscrapy"))
}

#[test]
fn cli_version_and_settings_redaction() {
    let out = bin().arg("version").output().expect("version");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("rustscrapy 0.1.0"));

    let s_out = bin()
        .args([
            "settings",
            "--get",
            "proxies",
            "-s",
            "PROXIES=http://user:topsecret@proxy.example.com:8080",
        ])
        .output()
        .expect("settings");
    assert!(s_out.status.success());
    let s_txt = String::from_utf8_lossy(&s_out.stdout);
    assert!(!s_txt.contains("topsecret"));
    assert!(s_txt.contains("proxy.example.com:8080"));
}

#[test]
fn cli_startproject_genspider_list_parse_shell_and_export() {
    let tmp = tempfile::tempdir().expect("tmp");

    let sp = bin()
        .args(["startproject", "demo", "--dir"])
        .arg(tmp.path())
        .output()
        .expect("startproject");
    assert!(sp.status.success(), "{}", String::from_utf8_lossy(&sp.stderr));
    let proj_dir = tmp.path().join("demo");

    let gs = bin()
        .current_dir(&proj_dir)
        .args(["genspider", "docs", "example.com", "--template", "sitemap"])
        .output()
        .expect("genspider");
    assert!(gs.status.success());

    let list = bin().current_dir(&proj_dir).arg("list").output().expect("list");
    assert!(list.status.success());
    let list_txt = String::from_utf8_lossy(&list.stdout);
    assert!(list_txt.contains("example"));
    assert!(list_txt.contains("docs"));

    let html_path = tmp.path().join("sample.html");
    std::fs::write(
        &html_path,
        r#"<html><body><h1>RustScrapy</h1><a href="/next">Next Page</a><span class="p">$42.50</span></body></html>"#,
    )
    .expect("write html");

    let parse_css = bin()
        .args(["parse"])
        .arg(&html_path)
        .args(["--css", "h1::text", "--as-json"])
        .output()
        .expect("parse css");
    assert!(parse_css.status.success());
    assert!(String::from_utf8_lossy(&parse_css.stdout).contains("RustScrapy"));

    let parse_xp = bin()
        .args(["parse"])
        .arg(&html_path)
        .args(["--xpath", "//a/@href"])
        .output()
        .expect("parse xpath");
    assert!(parse_xp.status.success());
    assert_eq!(String::from_utf8_lossy(&parse_xp.stdout).trim(), "/next");

    let json_path = tmp.path().join("sample.json");
    std::fs::write(&json_path, r#"{"items":[{"name":"bolt"},{"name":"nut"}]}"#).expect("write json");
    let parse_jp = bin()
        .args(["parse"])
        .arg(&json_path)
        .args(["--json", "$.items[*].name"])
        .output()
        .expect("parse json");
    assert!(parse_jp.status.success());
    let jp_txt = String::from_utf8_lossy(&parse_jp.stdout);
    assert!(jp_txt.contains("bolt") && jp_txt.contains("nut"));

    // Interactive shell REPL via stdin pipe.
    let mut child = bin()
        .args(["shell"])
        .arg(&html_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("shell");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        writeln!(stdin, "css h1::text").expect("write");
        writeln!(stdin, "links").expect("write");
        writeln!(stdin, "quit").expect("write");
    }
    let sh_out = child.wait_with_output().expect("wait");
    assert!(sh_out.status.success());
    let sh_txt = String::from_utf8_lossy(&sh_out.stdout);
    assert!(sh_txt.contains("RustScrapy") && sh_txt.contains("/next"));

    // Export format conversions: JSONL -> CSV -> JSON -> XML -> Markdown -> SQLite -> JSONL.
    let jl_in = tmp.path().join("in.jsonl");
    std::fs::write(
        &jl_in,
        "{\"title\":\"A\",\"price\":\"10\"}\n{\"title\":\"B\",\"price\":\"20\"}\n",
    )
    .expect("jl");
    let csv_out = tmp.path().join("out.csv");
    let md_out = tmp.path().join("out.md");
    assert!(
        bin()
            .args(["export"])
            .arg(&jl_in)
            .arg(&csv_out)
            .arg("--overwrite")
            .output()
            .expect("export csv")
            .status
            .success()
    );
    assert!(
        bin()
            .args(["export"])
            .arg(&csv_out)
            .arg(&md_out)
            .arg("--overwrite")
            .output()
            .expect("export md")
            .status
            .success()
    );
    assert!(
        std::fs::read_to_string(&md_out)
            .expect("read md")
            .contains("| A | 10 |")
    );

    #[cfg(feature = "sqlite")]
    {
        let db_out = tmp.path().join("out.sqlite");
        let jl_round = tmp.path().join("round.jsonl");
        assert!(
            bin()
                .args(["export"])
                .arg(&jl_in)
                .arg(&db_out)
                .arg("--overwrite")
                .output()
                .expect("export sqlite")
                .status
                .success()
        );
        assert!(
            bin()
                .args(["export"])
                .arg(&db_out)
                .arg(&jl_round)
                .arg("--overwrite")
                .output()
                .expect("export round")
                .status
                .success()
        );
        assert!(
            std::fs::read_to_string(&jl_round)
                .expect("read")
                .contains("\"title\":\"B\"")
        );
    }
}

#[test]
fn cli_local_loopback_bench() {
    let out = bin()
        .args(["bench", "--pages", "15", "--concurrency", "4"])
        .output()
        .expect("bench");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let txt = String::from_utf8_lossy(&out.stdout);
    assert!(txt.contains("items=15"));
    assert!(txt.contains("errors=0"));
}

#[test]
fn cli_markdown_metadata_forms_and_probe_blockers() {
    let tmp = tempfile::tempdir().expect("tmp");
    let html_path = tmp.path().join("article.html");
    std::fs::write(
        &html_path,
        r#"<html lang="en"><head><title>Doc</title><meta property="og:title" content="OG Doc"></head>
        <body><nav><a href="/">Home</a></nav>
        <article><h1>Main Heading</h1><p>This is clean readable content designed for Rust extraction pipelines.</p></article>
        <form action="/submit" method="post"><input name="q" type="text"></form>
        </body></html>"#,
    )
    .expect("write");

    let md = bin()
        .args(["markdown"])
        .arg(&html_path)
        .arg("--readable")
        .output()
        .expect("md");
    assert!(md.status.success());
    let md_txt = String::from_utf8_lossy(&md.stdout);
    assert!(md_txt.contains("# Main Heading"));
    assert!(!md_txt.contains("Home"));

    let meta = bin().args(["metadata"]).arg(&html_path).output().expect("meta");
    assert!(meta.status.success());
    assert!(String::from_utf8_lossy(&meta.stdout).contains("OG Doc"));

    let forms = bin().args(["forms"]).arg(&html_path).output().expect("forms");
    assert!(forms.status.success());
    assert!(String::from_utf8_lossy(&forms.stdout).contains("/submit"));

    let probe = bin()
        .args(["probe-blockers"])
        .arg(&html_path)
        .arg("--as-json")
        .output()
        .expect("probe");
    assert!(probe.status.success());
    assert_eq!(String::from_utf8_lossy(&probe.stdout).trim(), "null");
}
