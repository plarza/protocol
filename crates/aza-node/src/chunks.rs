//! Chunks' bytes, a file each beside the database: `<database>.chunks/<identity>/<app>/<name>`.
//! The database says which exist; it only comes to say so once the file is whole and on the disk.
use aza::crypto::Hash;
use aza::node::hex;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn path(files: &Path, identity: &Hash, app: &str, name: &Hash) -> PathBuf {
    // An app ID is a domain in lowercase, so it can't lead anywhere else.
    files.join(hex(identity)).join(app).join(hex(name))
}

/// Whether a chunk's file is there and has its size.
pub fn has(path: &Path, size: u64) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() == size)
}

/// Whether a chunk's file is there but holds something else than it is named for.
pub fn damaged(path: &Path, name: &Hash) -> bool {
    std::fs::read(path).is_ok_and(|d| aza::crypto::sha256(&d) != *name)
}

/// Whether it holds exactly these bytes: a damaged one is written again.
pub fn holds(path: &Path, data: &[u8]) -> bool {
    has(path, data.len() as u64) && std::fs::read(path).is_ok_and(|d| d == data)
}

/// Writes a chunk's bytes where they wait for the database to take the chunk.
pub fn write(path: &Path, data: &[u8]) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(path.parent().expect("chunks are in folders"))?;
    let waiting = path.with_extension(hex(&aza::crypto::random::<8>()));
    let mut f = std::fs::File::create(&waiting)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(waiting)
}

/// Deletes chunks half written when the node last stopped. A whole one the database doesn't know
/// is left: the database may be an older copy, and the client that has the file will send it again.
pub fn sweep(files: &Path) {
    let list = |dir: PathBuf| std::fs::read_dir(dir).into_iter().flatten().flatten().map(|f| f.path());
    for file in list(files.to_owned()).flat_map(list).flat_map(list) {
        if file.extension().is_some() {
            let _ = std::fs::remove_file(file);
        }
    }
}
