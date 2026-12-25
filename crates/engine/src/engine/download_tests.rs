//! `Engine::download`: the route it takes, what it sends, and the file it leaves.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use concord_common::sync::lock;
use concord_platform::HomeDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use super::fetch_tests::{gzip, lines, reply, self_signed, server};
use super::resource_ops::{DownloadRequest, Downloaded};
use super::tests::{bare_engine, running, setup_request};
use crate::{Engine, Failure};

const FILE: &str = "temp/fetched";

fn ask(url: String, direct: bool) -> DownloadRequest {
    DownloadRequest {
        url,
        file: FILE.into(),
        direct,
        check_certificate: true,
        user_agent: None,
        limit: None,
        timeout: Some(Duration::from_secs(10)),
    }
}

async fn initialized() -> (Arc<Engine>, tempfile::TempDir) {
    let (engine, home) = (bare_engine(), tempfile::tempdir().unwrap());
    let path = home.path().to_str().unwrap();
    engine.init_async(path, 0).await.unwrap();
    (engine, home)
}

fn held(home: &Path) -> Option<Vec<u8>> {
    std::fs::read(home.join(FILE)).ok()
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let found = headers.iter().find(|(key, _)| key == name);
    found.map(|(_, value)| value.as_str())
}

#[tokio::test]
async fn a_core_no_config_was_applied_to_downloads() {
    let named = "Content-Disposition: attachment; filename=\"";
    let mut answer = format!("HTTP/1.1 200 OK\r\n{named}").into_bytes();
    answer.extend_from_slice(b"\xc3\xa9\"\r\nContent-Length: 3\r\nConnection: close\r\n\r\nnew");
    let (port, heads) = server(BTreeMap::from([("/a", answer)])).await;
    let (engine, home) = initialized().await;
    std::fs::create_dir(home.path().join("temp")).unwrap();
    std::fs::write(home.path().join(FILE), "older and longer").unwrap();
    let mut asked = ask(format!("http://127.0.0.1:{port}/a"), true);
    asked.user_agent = Some("host/1".into());
    let Downloaded {
        status,
        headers,
        size,
    } = engine.download(asked).await.unwrap();
    assert_eq!((status, size), (200, Some(3)));
    let name = header(&headers, "content-disposition");
    assert_eq!(name, Some("attachment; filename=\"\u{c3}\u{a9}\""));
    assert_eq!(held(home.path()).unwrap(), b"new");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let written = std::fs::metadata(home.path().join(FILE)).unwrap();
        assert_eq!(written.permissions().mode() & 0o777, 0o600);
    }
    let sent = lines(lock(&heads).last().unwrap());
    assert_eq!(header(&sent, "user-agent"), Some("host/1"));
    assert_eq!(header(&sent, "authorization"), None);
    assert_eq!(
        std::fs::read_dir(home.path().join("temp")).unwrap().count(),
        1
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn a_download_by_the_rules_is_refused_while_no_config_that_applied_is_in_force() {
    let (port, heads) = server(BTreeMap::from([("/a", reply("200 OK", "", b"new"))])).await;
    let url = format!("http://127.0.0.1:{port}/a");
    let (engine, home) = initialized().await;
    let refused = async |engine: &Engine| {
        let by_rules = engine.download(ask(url.clone(), false)).await;
        assert!(matches!(by_rules, Err(Failure::NoRules)));
        assert!(lock(&heads).is_empty() && held(home.path()).is_none());
    };
    refused(&engine).await;
    assert!(engine.runtime().is_none());

    let applying = engine.state.clone().lock_owned().await;
    let current = engine.home().unwrap();
    engine.ensure_bootstrap(&current).await.unwrap();
    refused(&engine).await;
    drop(applying);

    let config = home.path().join("config.yaml");
    std::fs::write(&config, "rules:\n  - NOT-A-RULE\n").unwrap();
    engine.setup(setup_request()).await.unwrap_err();
    refused(&engine).await;
    engine.download(ask(url.clone(), true)).await.unwrap();

    std::fs::write(&config, "rules:\n  - MATCH,DIRECT\n").unwrap();
    engine.setup(setup_request()).await.unwrap();
    engine.download(ask(url.clone(), false)).await.unwrap();
    engine.shutdown().await;
}

#[tokio::test]
async fn a_core_no_config_was_applied_to_reads_a_remote_rule_set() {
    let rules = b"payload:\n  - '+.example.com'\n";
    let (port, _) = server(BTreeMap::from([("/r", reply("200 OK", "", rules))])).await;
    let url = format!("http://127.0.0.1:{port}/r");
    for compiles in [false, true] {
        let (engine, home) = initialized().await;
        let read = if compiles {
            engine.compile_rule_set("r", &url, false).await
        } else {
            engine.inspect_rule_set("r", &url, false).await
        };
        assert_eq!(read.unwrap().behavior, "domain");
        assert!(home.path().join("providers/rules/r").exists());
        engine.shutdown().await;
    }
}

#[tokio::test]
async fn a_download_waits_for_an_apply_that_has_not_made_a_route_yet() {
    let (port, _) = server(BTreeMap::from([("/a", reply("200 OK", "", b"new"))])).await;
    let (engine, home) = initialized().await;
    let applying = engine.state.clone().lock_owned().await;
    let mut download = Box::pin(engine.download(ask(format!("http://127.0.0.1:{port}/a"), true)));
    let early = tokio::time::timeout(Duration::from_millis(100), &mut download).await;
    assert!(early.is_err() && engine.runtime().is_none());
    drop(applying);
    download.await.unwrap();
    assert_eq!(held(home.path()).unwrap(), b"new");
    engine.shutdown().await;
}

#[tokio::test]
async fn only_a_download_by_the_rules_asks_them() {
    let (port, _) = server(BTreeMap::from([("/a", reply("200 OK", "", b"new"))])).await;
    let url = format!("http://127.0.0.1:{port}/a");
    for (rule, admits) in [
        ("IP-CIDR,127.0.0.0/8", true),
        ("PROCESS-NAME,concord", true),
        ("PROCESS-NAME,FlClash", false),
        ("IN-TYPE,INNER", true),
        ("IN-TYPE,HTTP", false),
        ("SRC-IP-CIDR,127.0.0.0/8", false),
    ] {
        let config = format!("rules:\n  - {rule},DIRECT\n  - MATCH,REJECT\n");
        let (engine, _, _home) = running(&config).await;
        let by_rules = engine.download(ask(url.clone(), false)).await;
        assert_eq!(by_rules.is_ok(), admits, "{rule}");
        engine.download(ask(url.clone(), true)).await.unwrap();
        engine.shutdown().await;
    }
}

#[tokio::test]
async fn a_download_checks_the_certificate_as_it_was_told_whatever_the_core_does() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let acceptor = self_signed();
        while let Ok((socket, _)) = listener.accept().await {
            let Ok(mut socket) = acceptor.accept(socket).await else {
                continue;
            };
            let _ = socket.read(&mut [0; 1024]).await;
            let _ = socket.write_all(&reply("200 OK", "", b"new")).await;
            let _ = socket.shutdown().await;
        }
    });
    let (engine, _home) = initialized().await;
    for skip_cert_verify in [false, true] {
        let options = concord_common::CoreOptions {
            skip_cert_verify,
            ..Default::default()
        };
        engine.shared.fetcher.options.store(Arc::new(options));
        for checks in [false, true] {
            let mut asked = ask(format!("https://127.0.0.1:{port}/a"), true);
            asked.check_certificate = checks;
            let done = engine.download(asked).await;
            assert_eq!(done.is_ok(), !checks, "{skip_cert_verify}");
        }
    }
    engine.shutdown().await;
}

#[test]
fn a_download_is_held_to_128_mib_and_given_20_seconds_unless_told_less() {
    const MIB: u64 = 1024 * 1024;
    let (long, short) = (Duration::from_secs(60), Duration::from_secs(1));
    for (limit, timeout, expected) in [
        (None, None, (128 * MIB, Duration::from_secs(20))),
        (Some(129 * MIB), Some(long), (128 * MIB, long)),
        (Some(MIB), Some(short), (MIB, short)),
    ] {
        let mut asked = ask("http://h/".into(), false);
        (asked.limit, asked.timeout) = (limit, timeout);
        let fetch = asked.fetch();
        assert_eq!((fetch.limit, fetch.timeout), expected);
    }
}

/// Answers a head and part of a body, and the rest once told to.
async fn slow_server(body: &'static [u8]) -> (u16, oneshot::Receiver<()>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ((started, starts), (finish, finishes)) = (oneshot::channel(), oneshot::channel());
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let _ = socket.read(&mut [0; 1024]).await.unwrap();
        let answer = reply("200 OK", "", body);
        let (first, rest) = answer.split_at(answer.len() - body.len() / 2);
        socket.write_all(first).await.unwrap();
        started.send(()).unwrap();
        let _ = finishes.await;
        let _ = socket.write_all(rest).await;
    });
    (port, starts, finish)
}

#[tokio::test]
async fn of_two_downloads_into_one_file_the_last_to_finish_stays_whole() {
    let (slow, started, finish) = slow_server(b"the slow body").await;
    let (quick, _) = server(BTreeMap::from([("/a", reply("200 OK", "", b"quick"))])).await;
    let (engine, home) = initialized().await;
    let slow = {
        let engine = engine.clone();
        let asked = ask(format!("http://127.0.0.1:{slow}/a"), true);
        tokio::spawn(async move { engine.download(asked).await })
    };
    let started = tokio::time::timeout(Duration::from_secs(10), started);
    started.await.unwrap().unwrap();
    let asked = ask(format!("http://127.0.0.1:{quick}/a"), true);
    engine.download(asked).await.unwrap();
    assert_eq!(held(home.path()).unwrap(), b"quick");
    finish.send(()).unwrap();
    slow.await.unwrap().unwrap();
    assert_eq!(held(home.path()).unwrap(), b"the slow body");
    engine.shutdown().await;
}

#[tokio::test]
async fn what_fails_leaves_the_file_and_names_no_secret() {
    let zipped = reply(
        "200 OK",
        "Content-Encoding: gzip\r\n",
        &gzip(&"a".repeat(2000)),
    );
    let (port, _) = server(BTreeMap::from([
        (
            "/missing?token=SECRET",
            reply("404 Not Found", "", &[b'a'; 1001]),
        ),
        ("/long?token=SECRET", reply("200 OK", "", &[b'a'; 1001])),
        ("/zipped?token=SECRET", zipped),
        (
            "/lost?token=SECRET",
            reply("302 Found", "Location: ftp://u:SECRET@h/SECRET\r\n", b""),
        ),
    ]))
    .await;
    let (stalls, _started, _finish) = slow_server(b"never whole").await;
    let (engine, home) = initialized().await;
    std::fs::create_dir(home.path().join("temp")).unwrap();
    std::fs::write(home.path().join(FILE), "kept").unwrap();
    let ask = |port: u16, path: &str| {
        let url = format!("http://u:SECRET@127.0.0.1:{port}/{path}?token=SECRET");
        DownloadRequest {
            limit: Some(1000),
            timeout: Some(Duration::from_millis(500)),
            ..ask(url, true)
        }
    };

    let refused = engine.download(ask(port, "missing")).await.unwrap();
    assert_eq!((refused.status, refused.size), (404, None));
    for (port, path) in [
        (port, "long"),
        (port, "zipped"),
        (port, "lost"),
        (stalls, "a"),
        (1, "closed"),
    ] {
        let failure = engine.download(ask(port, path)).await.err().unwrap();
        let timed_out = matches!(&failure, Failure::Request { timed_out, .. } if *timed_out);
        assert_eq!(timed_out, port == stalls, "{failure}");
        let mut cause: Option<&dyn std::error::Error> = Some(&failure);
        while let Some(err) = cause {
            assert!(!format!("{err} {err:?}").contains("SECRET"), "{err:?}");
            cause = err.source();
        }
    }
    for url in ["ftp://u:SECRET@h/a", "http://u:SECRET@", "SECRET"] {
        let mut asked = ask(port, "a");
        asked.url = url.into();
        let failure = engine.download(asked).await.err().unwrap();
        assert!(matches!(failure, Failure::InvalidArguments(_)), "{failure}");
        assert!(!failure.to_string().contains("SECRET"), "{failure}");
    }
    assert_eq!(held(home.path()).unwrap(), b"kept");
    assert_eq!(
        std::fs::read_dir(home.path().join("temp")).unwrap().count(),
        1
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn a_download_goes_to_a_plain_name_in_temp_alone() {
    let (port, heads) = server(BTreeMap::from([("/a", reply("200 OK", "", b"new"))])).await;
    let (engine, home) = initialized().await;
    let absolute = home.path().join(FILE).to_str().unwrap().to_string();
    for file in [
        "",
        "temp",
        "temp/",
        "temp/..",
        "temp/../config.yaml",
        "temp/a/b",
        "temp/a\\b",
        "temp/a:b",
        "config.yaml",
        absolute.as_str(),
    ] {
        let mut asked = ask(format!("http://127.0.0.1:{port}/a"), true);
        asked.file = file.into();
        let failure = engine.download(asked).await.err().unwrap();
        assert!(matches!(failure, Failure::InvalidArguments(_)), "{file}");
    }
    assert!(lock(&heads).is_empty());
    engine.shutdown().await;
}

/// The home as an elevated core opens it. Run as root, the files are to be another user's.
#[cfg(unix)]
#[tokio::test]
async fn an_elevated_core_follows_no_link_and_gives_the_file_to_the_user() {
    use std::os::unix::fs::{MetadataExt, chown, symlink};
    let (port, _) = server(BTreeMap::from([("/a", reply("200 OK", "", b"new"))])).await;
    let asked = || ask(format!("http://127.0.0.1:{port}/a"), true);
    let (home, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let made = home.path().metadata().unwrap();
    let (uid, gid) = match made.uid() {
        0 => (65534, 65534),
        uid => (uid, made.gid()),
    };
    chown(home.path(), Some(uid), Some(gid)).unwrap();
    let engine = bare_engine();
    let elevated = HomeDir::with_owner(home.path(), uid, gid);
    engine.init_with_home(elevated, 0).await.unwrap();

    let (temp, target) = (home.path().join("temp"), outside.path().join("fetched"));
    std::fs::write(&target, "kept").unwrap();
    symlink(outside.path(), &temp).unwrap();
    engine.download(asked()).await.err().unwrap();
    std::fs::remove_file(&temp).unwrap();
    std::fs::create_dir(&temp).unwrap();
    chown(&temp, Some(uid), Some(gid)).unwrap();
    symlink(&target, home.path().join(FILE)).unwrap();
    engine.download(asked()).await.err().unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"kept");

    std::fs::remove_file(home.path().join(FILE)).unwrap();
    engine.download(asked()).await.unwrap();
    let written = std::fs::symlink_metadata(home.path().join(FILE)).unwrap();
    assert_eq!((written.uid(), written.gid()), (uid, gid));
    assert_eq!(written.mode() & 0o777, 0o600);
    assert_eq!(held(home.path()).unwrap(), b"new");
    engine.shutdown().await;
}
