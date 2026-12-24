//! Stands between client and node: counts requests and bytes, and holds each piece back by half
//! the round trip each way. A new connection first waits one round trip, as TCP's does.
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

#[derive(Default)]
struct Shared {
    delay_us: AtomicU64,
    requests: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
}

pub struct Counts {
    pub requests: u64,
    pub up: u64,
    pub down: u64,
}

pub struct Proxy {
    pub url: String,
    shared: Arc<Shared>,
}

/// What every request's first line ends with.
const LINE_END: &[u8] = b" HTTP/1.1\r\n";

impl Proxy {
    pub async fn start(to: u16) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let url = format!("http://{}", listener.local_addr().unwrap());
        let shared = Arc::new(Shared::default());
        let all = shared.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let shared = all.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(shared.delay()).await;
                    let Ok(node) = TcpStream::connect(("127.0.0.1", to)).await else { return };
                    let _ = (client.set_nodelay(true), node.set_nodelay(true));
                    let ((cr, cw), (nr, nw)) = (client.into_split(), node.into_split());
                    tokio::spawn(carry(cr, nw, shared.clone(), true));
                    carry(nr, cw, shared, false).await;
                });
            }
        });
        Proxy { url, shared }
    }

    pub fn set_delay(&self, round_trip: Duration) {
        self.shared.delay_us.store(round_trip.as_micros() as u64, Relaxed);
    }

    pub fn counts(&self) -> Counts {
        let s = &self.shared;
        Counts { requests: s.requests.load(Relaxed), up: s.up.load(Relaxed), down: s.down.load(Relaxed) }
    }
}

impl Shared {
    fn delay(&self) -> Duration {
        Duration::from_micros(self.delay_us.load(Relaxed))
    }
}

async fn carry(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin + Send + 'static,
    s: Arc<Shared>,
    up: bool,
) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    tokio::spawn(async move {
        while let Some((due, piece)) = rx.recv().await {
            tokio::time::sleep_until(due).await;
            if to.write_all(&piece).await.is_err() {
                return;
            }
        }
        let _ = to.shutdown().await;
    });
    // The end of the last piece, for a line cut in two.
    let mut tail: Vec<u8> = Vec::new();
    let mut buffer = vec![0; 1 << 16];
    while let Ok(n @ 1..) = from.read(&mut buffer).await {
        let piece = &buffer[..n];
        if up {
            tail.extend_from_slice(piece);
            let lines = tail.windows(LINE_END.len()).filter(|w| *w == LINE_END).count();
            s.requests.fetch_add(lines as u64, Relaxed);
            tail.drain(..tail.len().saturating_sub(LINE_END.len() - 1));
        }
        if up { &s.up } else { &s.down }.fetch_add(n as u64, Relaxed);
        if tx.send((Instant::now() + s.delay() / 2, piece.to_vec())).is_err() {
            return;
        }
    }
}
