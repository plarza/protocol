//! Running real nodes for the end-to-end tests.
use aza::Value;
use aza::client::Client;
use aza::crypto::Hash;
use aza::handle::Resolver;
use aza::journal::{Append, Appended, Cursor, Entry, Page};
use aza_node::Config;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

/// Starts a node on a free loopback port and returns its URL.
pub async fn node() -> String {
    node_with(|_| {}).await
}

pub async fn node_with(configure: impl FnOnce(&mut Config)) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mut config = Config::new(&url);
    configure(&mut config);
    tokio::spawn(aza_node::serve(config, listener));
    url
}

/// A DNS resolver holding records the test sets, standing in for DNS-over-HTTPS.
#[derive(Default)]
pub struct FakeDns {
    records: Mutex<HashMap<String, Vec<String>>>,
}

impl FakeDns {
    pub fn set(&self, name: &str, txt: &str) {
        self.records.lock().unwrap().entry(name.into()).or_default().push(txt.into());
    }
}

impl Resolver for FakeDns {
    async fn txt(&self, name: &str) -> aza::Result<Vec<String>> {
        Ok(self.records.lock().unwrap().get(name).cloned().unwrap_or_default())
    }
}

/// The same for the released client library.
#[derive(Default)]
pub struct OldDns(FakeDns);

impl OldDns {
    pub fn set(&self, name: &str, txt: &str) {
        self.0.set(name, txt)
    }
}

impl aza_old::handle::Resolver for OldDns {
    async fn txt(&self, name: &str) -> aza_old::Result<Vec<String>> {
        Ok(self.0.txt(name).await.expect("the fake always answers"))
    }
}

/// An app's data as the smallest app would sync it: a batch sets one name, items set theirs, and
/// a snapshot is a list of names and values.
#[derive(Clone, Default)]
pub struct Notes {
    cursor: Option<Cursor>,
    pub notes: BTreeMap<String, Vec<u8>>,
}

pub fn note(name: &str, data: &[u8]) -> Vec<u8> {
    Value::Array(vec![name.into(), data.into()]).to_bytes()
}

impl Notes {
    fn set(&mut self, note: &[u8]) {
        let v = Value::from_bytes(note).expect("a note");
        let [name, data] = v.as_array().expect("a pair") else { panic!("a pair") };
        self.notes.insert(name.as_text().unwrap().into(), data.as_bytes().unwrap().to_vec());
    }

    pub fn apply(&mut self, page: Page) {
        for part in page.snapshot.into_iter().flat_map(|s| s.parts) {
            self.set(&part);
        }
        for e in page.entries {
            match e {
                Entry::Batch { data, .. } => self.set(&data),
                Entry::Item { name, data, .. } => drop(self.notes.insert(name, data)),
                Entry::Unreadable { seq } => panic!("unreadable entry {seq}"),
            }
        }
        self.cursor = Some(page.cursor);
    }

    pub fn cursor(&self) -> Cursor {
        self.cursor.unwrap_or(Cursor::START)
    }

    /// Reads until there is no more.
    pub async fn read(&mut self, c: &Client) -> aza::Result<()> {
        loop {
            let page = c.journal()?.sync(&self.cursor(), None).await?;
            let more = page.more;
            self.apply(page);
            if !more {
                return Ok(());
            }
        }
    }
}

/// Stores a note as the client's next batch.
pub async fn write(c: &Client, name: &str, data: &[u8]) -> aza::Result<Appended> {
    let journal = c.journal()?;
    let last = journal.sync(&Cursor::START, None).await?.last_n;
    let data = note(name, data);
    let append = Append { n: last + 1, time: journal.now(), data: &data };
    Ok(journal.sync(&Cursor::START, Some(append)).await?.append.expect("an answer to the batch"))
}

/// Every note, as a new device reads them.
pub async fn read(c: &Client) -> aza::Result<BTreeMap<String, Vec<u8>>> {
    let mut notes = Notes::default();
    notes.read(c).await?;
    Ok(notes.notes)
}

pub fn short(h: &Hash) -> String {
    h[..4].iter().map(|b| format!("{b:02x}")).collect()
}
