# Benchmark: the journal beside AzaKit 0.5.3

2026-12-25, azalab-1 (it also runs live services, so compare the two versions, not the times themselves). `cargo run --release -p aza-bench -- <folder> 5` through `remote.sh`; medians, runs in brackets; load 2.3 before, 2.2 after; after the fixes from the review. Client and node are separate processes; plain HTTP/1.1 through a proxy that adds the round trip and no bandwidth limit. Invented data with a Timeline account's shape: 1,042 items, about 12.5 MB; a change is 256 bytes.

| Work | Round trip | | Requests | Sent KB | Received KB | Time ms (min–max) | Client CPU ms | Node CPU ms | Client peak MB | Node peak MB | Node wrote KB |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| full read, stored as items | 0 ms | old (5) | 1044 | 5081 | 17766 | 6963 (4825–7469) | 2139 | 1890 | 72.9 | 75.6 | 15661 |
| full read, stored as items | 0 ms | new (5) | 2 | 10.1 | 12719 | 172 (165–271) | 56.0 | 110 | 73.1 | 79.5 | 0 |
| new device | 0 ms | old (5) | 1044 | 5081 | 17766 | 5467 (4700–6155) | 1386 | 1257 | 72.7 | 75.6 | 15661 |
| new device | 0 ms | new (5) | 4 | 19.9 | 12512 | 117 (115–1639) | 94.4 | 85.6 | 73.2 | 79.5 | 0 |
| nothing changed | 0 ms | old (5) | 1 | 4.8 | 0.1 | 4.4 (3.7–4.5) | 0.8 | 1.3 | 72.8 | 75.8 | 12.4 |
| nothing changed | 0 ms | new (5) | 1 | 5.1 | 0.2 | 4.2 (3.8–4.8) | 0.9 | 1.1 | 73.0 | 79.4 | 0 |
| receive 1 change | 0 ms | old (5) | 2 | 9.7 | 5.4 | 8.2 (7.8–8.8) | 1.7 | 2.0 | 72.9 | 75.7 | 24.7 |
| receive 1 change | 0 ms | new (5) | 1 | 5.1 | 0.7 | 3.9 (3.0–4.4) | 0.7 | 1.0 | 73.2 | 79.5 | 0 |
| send 1 change | 0 ms | old (5) | 3 | 10.3 | 22.1 | 13.3 (13.0–13.8) | 2.2 | 4.0 | 72.9 | 75.7 | 41.2 |
| send 1 change | 0 ms | new (5) | 1 | 5.5 | 0.2 | 10.3 (7.2–11.2) | 0.7 | 1.2 | 73.1 | 79.4 | 37.1 |
| send 1,024 changes | 0 ms | old (5) | 3072 | 10568 | 22636 | 15133 (14888–20701) | 2374 | 5216 | 72.8 | 75.7 | 54144 |
| send 1,024 changes | 0 ms | new (5) | 1 | 267 | 0.2 | 23.8 (19.7–24.9) | 4.3 | 5.8 | 73.1 | 79.4 | 305 |
| full read, stored as items | 50 ms | old (5) | 1044 | 5081 | 17766 | 56736 (56701–57033) | 926 | 876 | 72.7 | 75.7 | 15632 |
| full read, stored as items | 50 ms | new (5) | 2 | 10.1 | 12719 | 313 (311–315) | 54.9 | 105 | 73.3 | 79.4 | 0 |
| new device | 50 ms | old (5) | 1044 | 5081 | 17766 | 56754 (56686–57096) | 928 | 877 | 72.7 | 75.7 | 15043 |
| new device | 50 ms | new (5) | 4 | 19.9 | 12512 | 317 (310–342) | 91.3 | 84.6 | 73.2 | 79.1 | 0 |
| nothing changed | 50 ms | old (5) | 1 | 4.8 | 0.1 | 53.5 (52.7–53.6) | 0.4 | 0.7 | 72.7 | 75.8 | 12.4 |
| nothing changed | 50 ms | new (5) | 1 | 5.1 | 0.2 | 54.0 (53.8–54.1) | 0.7 | 0.7 | 73.2 | 79.2 | 0 |
| receive 1 change | 50 ms | old (5) | 2 | 9.7 | 5.4 | 108 (107–108) | 1.4 | 1.5 | 73.0 | 75.6 | 24.7 |
| receive 1 change | 50 ms | new (5) | 1 | 5.1 | 0.7 | 53.9 (53.8–54.2) | 0.5 | 0.8 | 73.2 | 79.2 | 0 |
| send 1 change | 50 ms | old (5) | 3 | 10.3 | 22.1 | 163 (162–164) | 2.1 | 3.8 | 72.6 | 75.6 | 41.2 |
| send 1 change | 50 ms | new (5) | 1 | 5.5 | 0.2 | 60.3 (57.0–65.7) | 0.5 | 1.1 | 73.2 | 79.2 | 37.1 |
| send 1,024 changes | 50 ms | old (3) | 3072 | 10568 | 22636 | 170843 (168877–173002) | 2597 | 6107 | 72.8 | 75.9 | 52660 |
| send 1,024 changes | 50 ms | new (5) | 1 | 267 | 0.2 | 77.8 (76.9–81.1) | 3.5 | 7.4 | 73.2 | 79.2 | 1497 |

- Peak memory is the same for both: it is the 64 MiB Argon2id check of an identity's proof of work, once per process, so it hides whatever syncing uses.
- "0 written" for reads: the request's nonce is saved within 64 seconds, together with others.
- Written on Linux is `write_bytes`, before the filesystem.
- The database now syncs to the disk with every write: sending one change takes about 6 ms more than before that (60 against 55 ms at a 50 ms round trip).
- The slowest new device with no round trip took 1.6 s once of five. Not looked into.

## Memory under a flood

`crates/aza-node/tests/memory.rs`, one run each: 32 requests at a time of up to 16 MiB that nobody signed, on every kind of address, then 2,048 watches. The unit gets 1 GiB.

| Node | Peak |
|---|---:|
| Released (0.5.3) | 1,664 MiB |
| This one | 262 MiB |
| This one, an account's own largest requests and answers | 351 MiB |
