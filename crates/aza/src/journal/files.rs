//! Files kept as chunks beside a journal.
use super::client::{AT_ONCE, TRIES, blocking, moved};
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

/// A chunk and its ciphertext.
type SealedChunk = (ChunkRef, Vec<u8>);

/// The next few chunks of a file, sealed, and how many bytes they hold.
fn read_window(from: &mut (impl Read + Seek), first: bool, key: &Hash) -> Result<(Vec<SealedChunk>, usize)> {
    if first {
        from.seek(SeekFrom::Start(0)).map_err(io)?;
    }
    let (mut sealed, mut read) = (Vec::new(), 0);
    while sealed.len() < AT_ONCE {
        let part = read_part(from)?;
        if part.is_empty() {
            break;
        }
        read += part.len();
        sealed.push(seal_chunk(key, &part));
        if part.len() < MAX_PART {
            break;
        }
    }
    Ok((sealed, read))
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

    async fn put(&self, source: impl Read + Seek + Send + 'static) -> Result<FileRef> {
        let mut source = source;
        for _ in 0..TRIES {
            let (back, stored) = self.put_once(source).await;
            // The identity moved to another node while this went on: all of it goes there.
            if !moved(&stored) {
                return stored;
            }
            source = back.ok_or(Error::Refused("the file can't be read again".into()))?;
            self.catch_up().await?;
        }
        Err(Error::Refused("too many moves between home nodes".into()))
    }

    /// Sends a file from its start to the home node as it is known now, and gives the source back.
    async fn put_once<S: Read + Seek + Send + 'static>(&self, source: S) -> (Option<S>, Result<FileRef>) {
        let mut source = Some(source);
        let stored = self.put_windows(&mut source).await;
        (source, stored)
    }

    async fn put_windows<S: Read + Seek + Send + 'static>(&self, source: &mut Option<S>) -> Result<FileRef> {
        let (_, key) = self.current().await?;
        let (node, signer) = (self.shared.node(), &self.shared.signer);
        let (mut size, mut all) = (0u64, Vec::new());
        loop {
            // A window of the file at a time, so memory doesn't grow with it.
            let mut from = source.take().ok_or(Error::Refused("the file can't be read again".into()))?;
            let first = all.is_empty();
            let (from, window) = blocking(move || {
                let window = read_window(&mut from, first, &key);
                (from, window)
            })
            .await;
            *source = Some(from);
            let (sealed, read) = window?;
            size += read as u64;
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
            if read < AT_ONCE * MAX_PART {
                return FileRef::new(size, all);
            }
        }
    }

    /// Writes a file to `to`, which appears only once it is whole. After a failure, call it
    /// again: it goes on from the last whole chunk.
    pub async fn get_file(&self, file: &FileRef, to: &Path) -> Result<()> {
        let part = partial(to, file);
        let (path, chunks) = (part.clone(), file.chunks.clone());
        // What an earlier try left, as far as it is what the file holds: after a power cut the
        // length can be there without the bytes.
        let (mut out, have) = blocking(move || {
            let mut out = File::options().create(true).truncate(false).read(true).write(true).open(path)?;
            let mut have = 0;
            for chunk in &chunks {
                let mut bytes = Vec::new();
                (&mut out).take(MAX_PART as u64).read_to_end(&mut bytes)?;
                if !is_chunk(chunk, &bytes) {
                    break;
                }
                have += 1;
            }
            let end = have as u64 * MAX_PART as u64;
            if out.metadata()?.len() > end {
                out.set_len(end)?;
            }
            out.seek(SeekFrom::End(0))?;
            Ok((out, have))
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

    /// Tells the node nothing here needs these files any more. Files with the same bytes share
    /// chunks: drop one only when no record names those bytes. The chunks stay 36 hours, for a
    /// device whose record of the same file is still on its way.
    pub async fn drop_files(&self, files: &[FileRef]) -> Result<()> {
        let names: Vec<Hash> = files.iter().flat_map(|f| f.chunks.iter().map(|c| c.name)).collect();
        self.drop_chunks(&names).await
    }

    /// `drop_files` by the names of chunks, for files that share some.
    pub async fn drop_chunks(&self, names: &[Hash]) -> Result<()> {
        for drop in names.chunks(MAX_HASHES) {
            self.ask_chunks(KeepRequest { keep: Vec::new(), drop: drop.to_vec() }).await?;
        }
        Ok(())
    }

    /// Keeps files that another device may have dropped, without sending them: for a record just
    /// read that names a file this device thought gone. False if the node lacks any of it: put it
    /// again.
    pub async fn keep_files(&self, files: &[FileRef]) -> Result<bool> {
        let names: Vec<Hash> = files.iter().flat_map(|f| f.chunks.iter().map(|c| c.name)).collect();
        let mut all = true;
        for keep in names.chunks(MAX_HASHES) {
            all &= self.ask_chunks(KeepRequest { keep: keep.to_vec(), drop: Vec::new() }).await?.is_empty();
        }
        Ok(all)
    }

    async fn ask_chunks(&self, request: KeepRequest) -> Result<Vec<Hash>> {
        for _ in 0..TRIES {
            let missing = self.shared.node().post_chunks(self.place(), &request, &self.shared.signer).await;
            if !moved(&missing) {
                return missing;
            }
            self.catch_up().await?;
        }
        Err(Error::Refused("too many moves between home nodes".into()))
    }

    /// The chunks the home node has on its disk for files, by name and size: any that no file the
    /// app knows of names can be dropped, and any file with one that isn't here is to be put again.
    pub async fn files(&self) -> Result<Vec<(Hash, u64)>> {
        // Asked of the home as it is now, not as it was when this last heard.
        self.catch_up().await?;
        let all = self.shared.node().get_chunks(self.place(), &self.shared.signer).await?;
        Ok(all.into_iter().filter(|c| c.file).map(|c| (c.name, c.size)).collect())
    }
}
