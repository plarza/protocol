//! Files kept as chunks beside a journal.
use super::client::{AT_ONCE, blocking};
use super::*;
use futures_util::StreamExt;
use futures_util::stream::{self, TryStreamExt};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

fn io(e: std::io::Error) -> Error {
    Error::File(e.to_string())
}

/// The next `MAX_PART` bytes, fewer at the end.
fn read_part(file: &mut impl Read) -> Result<Vec<u8>> {
    let mut part = Vec::new();
    file.take(MAX_PART as u64).read_to_end(&mut part).map_err(io)?;
    Ok(part)
}

/// Where a download is kept until it is whole: named by the file it is of, so what is there
/// already is always part of the same one.
fn partial(to: &Path, file: &FileRef) -> PathBuf {
    let mut name = to.as_os_str().to_owned();
    name.push(format!(".{}.part", crate::node::hex(&sha256(&file.to_bytes())[..8])));
    name.into()
}

impl Journal {
    /// Stores a file, sending only the chunks the node lacks, and returns what opens it: keep
    /// that in a batch. After a failure, call it again: what was sent stays.
    pub async fn put_file(&self, path: &Path) -> Result<FileRef> {
        let path = path.to_owned();
        let file = blocking(move || File::open(path)).await.map_err(io)?;
        self.put(file).await
    }

    pub async fn put_bytes(&self, data: &[u8]) -> Result<FileRef> {
        self.put(std::io::Cursor::new(data.to_vec())).await
    }

    async fn put(&self, source: impl Read + Send + 'static) -> Result<FileRef> {
        let (_, key) = self.current().await?;
        let (node, signer) = (self.shared.node(), &self.shared.signer);
        let mut source = source;
        let (mut size, mut all) = (0u64, Vec::new());
        loop {
            // A window of the file at a time, so memory doesn't grow with it.
            let (sealed, read, rest) = blocking(move || {
                let (mut sealed, mut read) = (Vec::new(), 0);
                while sealed.len() < AT_ONCE {
                    let part = read_part(&mut source)?;
                    if part.is_empty() {
                        break;
                    }
                    read += part.len();
                    sealed.push(seal_chunk(&key, &part));
                    if part.len() < MAX_PART {
                        break;
                    }
                }
                Ok::<_, Error>((sealed, read, source))
            })
            .await?;
            source = rest;
            size += read as u64;
            let last = read < AT_ONCE * MAX_PART;
            all.extend(sealed.iter().map(|(c, _)| *c));
            // One chunk is sent without asking first.
            let missing = match sealed.as_slice() {
                [] => Vec::new(),
                [(c, _)] => vec![c.name],
                several => {
                    let keep = several.iter().map(|(c, _)| c.name).collect();
                    node.post_chunks(self.place(), &KeepRequest { keep, drop: Vec::new() }, signer).await?
                }
            };
            let needed = sealed.into_iter().filter(|(c, _)| missing.contains(&c.name));
            let puts = needed.map(|(c, ciphertext)| {
                let (node, at) = (&node, self.place());
                async move { node.put_chunk(at, &c.name, ciphertext, true, signer).await }
            });
            stream::iter(puts.collect::<Vec<_>>()).buffer_unordered(AT_ONCE).try_collect::<()>().await?;
            if last {
                return FileRef::new(size, all);
            }
        }
    }

    /// Writes a file to `to`, which appears only once it is whole. After a failure, call it
    /// again: it goes on from the last whole chunk.
    pub async fn get_file(&self, file: &FileRef, to: &Path) -> Result<()> {
        let part = partial(to, file);
        let path = part.clone();
        let (mut out, have) = blocking(move || {
            let mut out = File::options().create(true).truncate(false).write(true).open(path)?;
            let have = out.metadata()?.len() / MAX_PART as u64;
            out.set_len(have * MAX_PART as u64)?;
            out.seek(SeekFrom::End(0))?;
            Ok((out, have as usize))
        })
        .await
        .map_err(io)?;
        let rest = file.chunks.iter().skip(have).map(|c| self.get_chunk(*c));
        let mut parts = stream::iter(rest.collect::<Vec<_>>()).buffered(AT_ONCE);
        while let Some(bytes) = parts.next().await {
            let bytes = bytes?;
            out = blocking(move || out.write_all(&bytes).map(|()| out)).await.map_err(io)?;
        }
        let (size, to) = (file.size, to.to_owned());
        blocking(move || {
            out.sync_all()?;
            if out.metadata()?.len() != size {
                drop(out);
                std::fs::remove_file(&part)?;
                return Err(std::io::Error::other("the download doesn't match the file"));
            }
            std::fs::rename(part, to)
        })
        .await
        .map_err(io)
    }

    /// Up to `len` bytes from `offset`, fetching only the chunks they are in.
    pub async fn read_file(&self, file: &FileRef, offset: u64, len: usize) -> Result<Vec<u8>> {
        let end = offset.saturating_add(len as u64).min(file.size);
        if offset >= end {
            return Ok(Vec::new());
        }
        let part = MAX_PART as u64;
        let (first, last) = ((offset / part) as usize, ((end - 1) / part) as usize);
        let wanted = file.chunks[first..=last].iter().map(|c| self.get_chunk(*c));
        let parts: Vec<Vec<u8>> = stream::iter(wanted.collect::<Vec<_>>()).buffered(AT_ONCE).try_collect().await?;
        let bytes = parts.concat();
        let start = (offset - first as u64 * part) as usize;
        bytes.get(start..start + (end - offset) as usize).map(<[u8]>::to_vec).ok_or(Error::Malformed("file reference"))
    }

    /// Deletes files' chunks from the node. Files with the same bytes share chunks: drop one only
    /// when nothing refers to those bytes any more.
    pub async fn drop_files(&self, files: &[FileRef]) -> Result<()> {
        let names: Vec<Hash> = files.iter().flat_map(|f| f.chunks.iter().map(|c| c.name)).collect();
        for drop in names.chunks(MAX_HASHES) {
            let request = KeepRequest { keep: Vec::new(), drop: drop.to_vec() };
            self.shared.node().post_chunks(self.place(), &request, &self.shared.signer).await?;
        }
        Ok(())
    }

    /// The chunks the node keeps for files, by name and size: any that no file the app knows of
    /// names can be dropped.
    pub async fn files(&self) -> Result<Vec<(Hash, u64)>> {
        let all = self.shared.node().get_chunks(self.place(), &self.shared.signer).await?;
        Ok(all.into_iter().filter(|c| c.file).map(|c| (c.name, c.size)).collect())
    }
}
