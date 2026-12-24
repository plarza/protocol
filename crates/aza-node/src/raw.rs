//! Answers put together from the bytes the node stores, which are deterministic CBOR already, so
//! they aren't decoded and encoded again. Readers check them whole (`aza_core::cbor::decode`).

fn head(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    match n {
        0..24 => out.push(m | n as u8),
        24..0x100 => out.extend([m | 24, n as u8]),
        0x100..0x1_0000 => {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        }
        0x1_0000..0x1_0000_0000 => {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend(n.to_be_bytes());
        }
    }
}

pub fn uint(n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    head(0, n, &mut out);
    out
}

/// An array of encoded values.
pub fn array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + items.iter().map(Vec::len).sum::<usize>());
    head(4, items.len() as u64, &mut out);
    for i in items {
        out.extend_from_slice(i);
    }
    out
}

/// A map of encoded values under different text keys, in deterministic order: shorter keys first,
/// then by their bytes.
pub fn map(mut entries: Vec<(&str, Vec<u8>)>) -> Vec<u8> {
    entries.sort_by_key(|(k, _)| (k.len(), *k));
    let mut out = Vec::with_capacity(9 + entries.iter().map(|(k, v)| 9 + k.len() + v.len()).sum::<usize>());
    head(5, entries.len() as u64, &mut out);
    for (k, v) in entries {
        head(3, k.len() as u64, &mut out);
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(&v);
    }
    out
}

/// Whether CBOR holds at most `max` values, counted without decoding: a value takes far more
/// memory than the byte it can be written in. What isn't CBOR is for the decoder to refuse.
pub fn at_most(bytes: &[u8], max: usize) -> bool {
    let (mut at, mut seen) = (0, 0);
    while at < bytes.len() {
        seen += 1;
        if seen > max {
            return false;
        }
        let (major, info) = (bytes[at] >> 5, bytes[at] & 31);
        let len = match info {
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => 0,
        };
        let Some(argument) = bytes.get(at + 1..at + 1 + len) else { return true };
        let n = if len == 0 { u64::from(info) } else { argument.iter().fold(0, |n, b| n << 8 | u64::from(*b)) };
        at += 1 + len;
        // Strings are passed over; arrays and maps are followed by what they hold.
        if major == 2 || major == 3 {
            at = usize::try_from(n).ok().and_then(|n| at.checked_add(n)).unwrap_or(bytes.len());
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use aza::Value;

    #[test]
    fn values_are_counted_without_decoding() {
        let v = Value::map([("a", Value::Array(vec![1u64.into(), "text".into()])), ("b", vec![0u8; 300].into())]);
        let b = v.to_bytes();
        // The map, two keys, the array, its two, and the bytes.
        assert!(super::at_most(&b, 7) && !super::at_most(&b, 6));
        assert!(super::at_most(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 1));
        assert!(!super::at_most(&[0; 100], 99));
    }

    /// Byte for byte what the verified encoder makes.
    #[test]
    fn raw_answers_are_deterministic_cbor() {
        for n in [0, 23, 24, 255, 256, 65_535, 65_536, u32::MAX as u64, u32::MAX as u64 + 1, u64::MAX] {
            assert_eq!(super::uint(n), Value::from(n).to_bytes());
        }
        for len in [0usize, 1, 23, 24, 300] {
            let items: Vec<Value> = (0..len as u64).map(Value::from).collect();
            let raw: Vec<Vec<u8>> = items.iter().map(Value::to_bytes).collect();
            assert_eq!(super::array(&raw), Value::Array(items).to_bytes());
        }
        let keys = ["items", "counter", "a", "seq", "batch", "envelopes", "a key of more than 24 bytes"];
        let raw = keys.iter().map(|k| (*k, super::uint(k.len() as u64))).collect();
        assert_eq!(super::map(raw), Value::map(keys.map(|k| (k, Value::from(k.len() as u64)))).to_bytes());
    }
}
