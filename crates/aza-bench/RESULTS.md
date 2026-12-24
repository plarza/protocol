# Benchmark: the journal beside AzaKit 0.5.3

2026-12-25, azalab-1 (it also runs live services, so compare the two versions, not the times themselves). `cargo run --release -p aza-bench -- <folder> 5` through `remote.sh`; medians, runs in brackets; load 2.7 before, 0.4 after. Client and node are separate processes; plain HTTP/1.1 through a proxy that adds the round trip and no bandwidth limit. Invented data with a Timeline account's shape: 1,042 items, about 12.5 MB; a change is 256 bytes.

| Work | Round trip | | Requests | Sent KB | Received KB | Time ms (min–max) | Client CPU ms | Node CPU ms | Client peak MB | Node peak MB | Node wrote KB |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| full read, stored as items | 0 ms | old (5) | 1044 | 5081 | 17766 | 7516 (6589–8576) | 2414 | 2134 | 72.9 | 75.7 | 15407 |
| full read, stored as items | 0 ms | new (5) | 2 | 9.9 | 12719 | 166 (162–168) | 55.1 | 101 | 73.2 | 79.2 | 0 |
| new device | 0 ms | old (5) | 1044 | 5081 | 17766 | 7981 (6724–8335) | 2637 | 2296 | 73.0 | 75.7 | 15291 |
| new device | 0 ms | new (5) | 4 | 19.6 | 12512 | 118 (112–124) | 92.3 | 79.5 | 73.2 | 79.3 | 0 |
| nothing changed | 0 ms | old (5) | 1 | 4.8 | 0.1 | 6.3 (4.6–7.0) | 1.2 | 2.0 | 72.9 | 75.7 | 12.4 |
| nothing changed | 0 ms | new (5) | 1 | 5.0 | 0.2 | 4.7 (3.8–4.7) | 0.4 | 0.6 | 73.2 | 79.2 | 0 |
| receive 1 change | 0 ms | old (5) | 2 | 9.7 | 5.4 | 13.5 (9.9–14.1) | 3.6 | 4.1 | 73.1 | 75.7 | 24.7 |
| receive 1 change | 0 ms | new (5) | 1 | 5.0 | 0.7 | 3.6 (3.5–4.3) | 0.5 | 0.6 | 73.2 | 79.1 | 0 |
| send 1 change | 0 ms | old (5) | 3 | 10.3 | 22.1 | 12.6 (12.2–13.0) | 1.6 | 3.2 | 72.8 | 75.7 | 41.2 |
| send 1 change | 0 ms | new (5) | 1 | 5.4 | 0.2 | 3.8 (3.6–4.0) | 0.4 | 0.7 | 73.1 | 79.2 | 37.1 |
| send 1,024 changes | 0 ms | old (5) | 3072 | 10568 | 22636 | 21126 (20887–22603) | 3824 | 9042 | 72.8 | 75.8 | 53508 |
| send 1,024 changes | 0 ms | new (5) | 1 | 267 | 0.2 | 15.3 (12.7–18.3) | 3.5 | 4.0 | 73.2 | 79.1 | 305 |
| full read, stored as items | 50 ms | old (5) | 1044 | 5081 | 17766 | 61658 (61454–61736) | 2910 | 2549 | 72.9 | 75.7 | 15410 |
| full read, stored as items | 50 ms | new (5) | 2 | 9.9 | 12719 | 352 (334–372) | 78.5 | 114 | 73.2 | 79.1 | 0 |
| new device | 50 ms | old (5) | 1044 | 5081 | 17766 | 61715 (61597–61896) | 2932 | 2553 | 72.9 | 75.7 | 14904 |
| new device | 50 ms | new (5) | 4 | 19.6 | 12512 | 335 (314–401) | 101 | 97.9 | 73.1 | 78.9 | 0 |
| nothing changed | 50 ms | old (5) | 1 | 4.8 | 0.1 | 57.4 (56.0–58.1) | 1.6 | 2.2 | 72.8 | 75.8 | 12.4 |
| nothing changed | 50 ms | new (5) | 1 | 5.0 | 0.2 | 54.7 (53.9–56.6) | 0.5 | 0.7 | 73.1 | 78.9 | 0 |
| receive 1 change | 50 ms | old (5) | 2 | 9.7 | 5.4 | 115 (113–117) | 4.1 | 4.8 | 73.1 | 75.6 | 24.7 |
| receive 1 change | 50 ms | new (5) | 1 | 5.0 | 0.7 | 54.1 (53.7–54.6) | 0.7 | 0.9 | 73.2 | 79.1 | 0 |
| send 1 change | 50 ms | old (5) | 3 | 10.3 | 22.1 | 178 (174–179) | 5.0 | 13.5 | 72.9 | 75.7 | 41.2 |
| send 1 change | 50 ms | new (5) | 1 | 5.4 | 0.2 | 54.8 (54.1–55.2) | 0.6 | 1.0 | 73.2 | 79.0 | 37.1 |
| send 1,024 changes | 50 ms | old (3) | 3072 | 10568 | 22636 | 184286 (184025–184321) | 6007 | 13428 | 73.0 | 75.6 | 52505 |
| send 1,024 changes | 50 ms | new (5) | 1 | 267 | 0.2 | 64.5 (62.7–66.9) | 3.6 | 5.1 | 73.3 | 78.8 | 305 |

- Peak memory is the same for both: it is the 64 MiB Argon2id check of an identity's proof of work, once per process, so it hides whatever syncing uses.
- "0 written" for reads: the request's nonce is saved within 64 seconds, together with others.
- Written on Linux is `write_bytes`, before the filesystem.
