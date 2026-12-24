//! Times syncing with this client library and node beside the last released ones (AzaKit 0.5.3).
//!
//! ```text
//! cargo run --release -p aza-bench -- <folder for its files> [runs]
//! ```
//!
//! Node and client are each a process of their own, so what each uses is counted apart. Between
//! them is a proxy that counts requests and bytes and holds everything back by half the round
//! trip. The data is invented, in the sizes and numbers a Timeline account has. One JSON object a
//! run goes to standard output, a table to standard error.
mod apps;
mod proxy;
mod usage;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};

/// Round trips to time, in milliseconds.
const DELAYS: [u64; 2] = [0, 50];

/// What is timed: its name, what the released library does for it, and what this one does.
const WORK: [(&str, &str); 6] = [
    ("full read, stored as items", "items"),
    ("new device", "snapshot"),
    ("nothing changed", "snapshot"),
    ("receive 1 change", "snapshot"),
    ("send 1 change", "snapshot"),
    ("send 1,024 changes", "snapshot"),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime");
    runtime.block_on(async {
        match args[..] {
            ["node", version, url, port, db] => apps::node(version, url, port, db).await,
            ["client", version, work, state] => apps::client(version, work, Path::new(state)).await,
            ["prepare", step, state, url] => apps::prepare(step, Path::new(state), url).await,
            [dir] => bench(Path::new(dir), 5).await,
            [dir, runs] => bench(Path::new(dir), runs.parse().expect("a number of runs")).await,
            _ => panic!("usage: aza-bench <folder> [runs]"),
        }
    });
}

fn this() -> Command {
    let mut c = Command::new(std::env::current_exe().expect("this program's path"));
    c.kill_on_drop(true);
    c
}

/// Starts a node on `db` behind the proxy's URL and waits until it answers.
async fn start_node(version: &str, url: &str, port: u16, db: &Path) -> Child {
    let node = this().args(["node", version, url, &port.to_string()]).arg(db).spawn().expect("the node starts");
    for _ in 0..1024 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return node;
        }
        tokio::time::sleep(Duration::from_millis(8)).await;
    }
    panic!("the node didn't start")
}

async fn stop_node(mut node: Child) {
    let pid = node.id().expect("it runs") as i32;
    unsafe { libc::kill(pid, libc::SIGTERM) };
    let _ = node.wait().await;
}

fn copy(from: &Path, to: &Path) {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir_all(to).expect("a folder");
    let status = std::process::Command::new("cp").arg("-R").arg(format!("{}/.", from.display())).arg(to).status();
    assert!(status.expect("cp runs").success());
}

struct Run {
    work: &'static str,
    version: &'static str,
    delay: u64,
    figures: Vec<(&'static str, f64)>,
}

async fn bench(dir: &Path, runs: usize) {
    std::fs::create_dir_all(dir).expect("a folder for the files");
    let port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let proxy = proxy::Proxy::start(port).await;
    let url = proxy.url.clone();
    // The account and its data, made once by the released library and node; then the same after
    // this library has taken it in and stored a snapshot.
    let items = dir.join("items");
    let _ = std::fs::remove_dir_all(&items);
    std::fs::create_dir_all(&items).unwrap();
    for (step, version, state) in [("items", "old", "items"), ("snapshot", "new", "snapshot")] {
        let state = dir.join(state);
        if step == "snapshot" {
            copy(&items, &state);
        }
        let node = start_node(version, &url, port, &state.join("node.db")).await;
        let status = this().args(["prepare", step]).arg(&state).arg(&url).status().await;
        assert!(status.unwrap().success(), "preparing {step}");
        stop_node(node).await;
    }
    let mut all: Vec<Run> = Vec::new();
    for delay in DELAYS {
        for (work, new_state) in WORK {
            for version in ["old", "new"] {
                // The slowest take minutes each.
                let slow = version == "old" && delay > 0 && work.contains("1,024");
                for _ in 0..if slow { runs.min(3) } else { runs } {
                    let state = dir.join("run");
                    copy(&dir.join(if version == "old" { "items" } else { new_state }), &state);
                    let figures = run(&proxy, version, work, delay, port, &state).await;
                    let fields: Vec<String> = figures.iter().map(|(k, v)| format!("\"{k}\":{v:.3}")).collect();
                    println!(
                        "{{\"work\":\"{work}\",\"version\":\"{version}\",\"rtt_ms\":{delay},{}}}",
                        fields.join(",")
                    );
                    all.push(Run { work, version, delay, figures });
                }
            }
        }
    }
    table(&all);
}

async fn run(
    proxy: &proxy::Proxy,
    version: &'static str,
    work: &str,
    delay: u64,
    port: u16,
    state: &PathBuf,
) -> Vec<(&'static str, f64)> {
    let node = start_node(version, &proxy.url, port, &state.join("node.db")).await;
    let node_pid = node.id().unwrap() as i32;
    let mut client = this()
        .args(["client", version, work])
        .arg(state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the client starts");
    let client_pid = client.id().unwrap() as i32;
    let mut said = BufReader::new(client.stdout.take().unwrap()).lines();
    let mut tell = client.stdin.take().unwrap();
    // Ready: opened, and past whatever it did to get where the work starts.
    said.next_line().await.unwrap().expect("the client got ready");
    proxy.set_delay(Duration::from_millis(delay));
    let (n0, c0, p0) = (usage::of(node_pid), usage::of(client_pid), proxy.counts());
    tell.write_all(b"go\n").await.unwrap();
    let took: f64 = said.next_line().await.unwrap().expect("the client finished").parse().unwrap();
    let (n1, c1, p1) = (usage::of(node_pid), usage::of(client_pid), proxy.counts());
    proxy.set_delay(Duration::ZERO);
    tell.write_all(b"done\n").await.unwrap();
    client.wait().await.unwrap();
    stop_node(node).await;
    vec![
        ("requests", (p1.requests - p0.requests) as f64),
        ("sent_kb", (p1.up - p0.up) as f64 / 1e3),
        ("received_kb", (p1.down - p0.down) as f64 / 1e3),
        ("wall_ms", took),
        ("client_cpu_ms", c1.cpu_ms - c0.cpu_ms),
        ("node_cpu_ms", n1.cpu_ms - n0.cpu_ms),
        ("client_peak_mb", c1.peak_mb),
        ("node_peak_mb", n1.peak_mb),
        ("node_written_kb", (n1.written - n0.written) as f64 / 1e3),
    ]
}

/// Medians, with the least and most of the time taken.
fn table(all: &[Run]) {
    eprintln!(
        "| Work | Round trip | | Requests | Sent KB | Received KB | Time ms (min–max) | Client CPU ms | Node CPU ms | Client peak MB | Node peak MB | Node wrote KB |"
    );
    eprintln!("|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for delay in DELAYS {
        for (work, _) in WORK {
            for version in ["old", "new"] {
                let runs: Vec<&Run> =
                    all.iter().filter(|r| r.work == work && r.version == version && r.delay == delay).collect();
                let column = |i: usize| {
                    let mut v: Vec<f64> = runs.iter().map(|r| r.figures[i].1).collect();
                    v.sort_by(f64::total_cmp);
                    (v[v.len() / 2], v[0], v[v.len() - 1])
                };
                let mut cells = vec![work.to_string(), format!("{delay} ms"), format!("{version} ({})", runs.len())];
                for (i, (name, _)) in runs[0].figures.iter().enumerate() {
                    let (mid, least, most) = column(i);
                    let text =
                        |v: f64| if v >= 100.0 || v == v.trunc() { format!("{v:.0}") } else { format!("{v:.1}") };
                    let spread = *name == "wall_ms";
                    let spread = if spread { format!(" ({}–{})", text(least), text(most)) } else { String::new() };
                    cells.push(format!("{}{spread}", text(mid)));
                }
                eprintln!("| {} |", cells.join(" | "));
            }
        }
    }
}
