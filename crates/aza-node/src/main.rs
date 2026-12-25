//! `aza-node`: runs an aza node.
//!
//! ```text
//! aza-node --url https://node.example [--listen 0.0.0.0:8080] [--db aza-node.db]
//!          [--min-work 6] [--quota 1000000] [--file-quota <bytes>] [--max-files <bytes>] [--max-total <bytes>]
//! aza-node --check <copy of a database>
//! ```
//!
//! `--check` reads all of a copy, chunks beside it too, says in numbers what it holds, and fails if
//! something is missing. It may change the copy: never give it a database in use.
use aza_node::Config;
use tokio::signal::unix::{SignalKind, signal};

fn usage() -> ! {
    eprintln!(
        "usage: aza-node --url <public URL> [--listen <addr>] [--db <file>] [--min-work <bits>] [--quota <bytes>] [--file-quota <bytes>] [--max-files <bytes>] [--max-total <bytes>]"
    );
    std::process::exit(2)
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let mut url = None;
    let mut listen = "127.0.0.1:8080".to_string();
    let mut db = Some("aza-node.db".to_string());
    let mut min_work = None;
    let mut quota = None;
    let mut file_quota = None;
    let mut max_files = None;
    let mut max_total = None;
    let mut check = None;
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--url" => url = Some(val()),
            "--check" => check = Some(val()),
            "--listen" => listen = val(),
            "--db" => db = Some(val()),
            "--min-work" => min_work = Some(val().parse().unwrap_or_else(|_| usage())),
            "--quota" => quota = Some(val().parse().unwrap_or_else(|_| usage())),
            "--file-quota" => file_quota = Some(val().parse().unwrap_or_else(|_| usage())),
            "--max-files" => max_files = Some(val().parse().unwrap_or_else(|_| usage())),
            "--max-total" => max_total = Some(val().parse().unwrap_or_else(|_| usage())),
            _ => usage(),
        }
    }
    if let Some(db) = check {
        let found = aza_node::check(&db).map_err(std::io::Error::other)?;
        println!("{found}");
        std::process::exit(i32::from(!found.is_whole()));
    }
    let mut config = Config::new(&url.unwrap_or_else(|| usage()));
    config.db = db;
    if let Some(w) = min_work {
        config.min_work = w;
    }
    config.max_total = max_total;
    config.max_files = max_files;
    if let Some(q) = quota {
        config.quota = q;
    }
    if let Some(q) = file_quota {
        config.file_quota = q;
    }
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    eprintln!("aza node {} listening on {listen}", config.url);
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let stop = async {
        tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
    };
    aza_node::serve_until(config, listener, stop).await
}
