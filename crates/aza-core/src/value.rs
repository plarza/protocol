//! Conveniences for building and reading CBOR values. Not part of the verified core: everything
//! that decides whether bytes are acceptable goes through `cbor::decode`.
use crate::cbor::{self, Value};

// Outside `verus!`: Verus rejects a derived `Clone` on a recursive type.
impl Clone for Value {
    fn clone(&self) -> Self {
        match self {
            Value::Uint(n) => Value::Uint(*n),
            Value::Nint(n) => Value::Nint(*n),
            Value::Bytes(b) => Value::Bytes(b.clone()),
            Value::Text(t) => Value::Text(t.clone()),
            Value::Array(a) => Value::Array(a.clone()),
            Value::Map(m) => Value::Map(m.clone()),
            Value::Bool(b) => Value::Bool(*b),
            Value::Null => Value::Null,
        }
    }
}

impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Uint(n) => write!(f, "{n}"),
            Value::Nint(n) => write!(f, "-{}", *n as u128 + 1),
            Value::Bytes(b) if b.len() > 8 => write!(f, "h'{}…'", hex(&b[..8])),
            Value::Bytes(b) => write!(f, "h'{}'", hex(b)),
            Value::Text(t) => write!(f, "{:?}", String::from_utf8_lossy(t)),
            Value::Array(a) => f.debug_list().entries(a).finish(),
            Value::Map(m) => f.debug_map().entries(m.iter().map(|(k, v)| (k, v))).finish(),
            Value::Bool(b) => write!(f, "{b}"),
            Value::Null => write!(f, "null"),
        }
    }
}

/// A map's entries in deterministic order, as the verified `sort::sort_entries` picks them.
fn in_order(entries: Vec<(Value, Value)>) -> Vec<(Value, Value)> {
    let order = crate::sort::sort_entries(&entries);
    let mut entries: Vec<Option<(Value, Value)>> = entries.into_iter().map(Some).collect();
    order.into_iter().map(|i| entries[i].take().expect("each entry is placed once")).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::Text(s.as_bytes().to_vec())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::Text(s.into_bytes())
    }
}

impl From<u64> for Value {
    fn from(n: u64) -> Self {
        Value::Uint(n)
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

impl From<Vec<u8>> for Value {
    fn from(b: Vec<u8>) -> Self {
        Value::Bytes(b)
    }
}

impl From<&[u8]> for Value {
    fn from(b: &[u8]) -> Self {
        Value::Bytes(b.to_vec())
    }
}

impl From<[u8; 32]> for Value {
    fn from(b: [u8; 32]) -> Self {
        Value::Bytes(b.to_vec())
    }
}

impl From<Vec<Value>> for Value {
    fn from(a: Vec<Value>) -> Self {
        Value::Array(a)
    }
}

impl Value {
    /// A map with text keys, its entries put in deterministic order.
    pub fn map<K: AsRef<str>>(entries: impl IntoIterator<Item = (K, Value)>) -> Value {
        Value::Map(entries.into_iter().map(|(k, v)| (Value::from(k.as_ref()), v)).collect()).sorted()
    }

    /// Puts every map's entries in deterministic order, recursively: keys sorted by their
    /// encodings, each key once with its first value (`sort::sort_entries`, verified).
    pub fn sorted(self) -> Value {
        match self {
            Value::Map(entries) => {
                let entries: Vec<(Value, Value)> = entries.into_iter().map(|(k, v)| (k.sorted(), v.sorted())).collect();
                Value::Map(in_order(entries))
            }
            Value::Array(items) => Value::Array(items.into_iter().map(Value::sorted).collect()),
            v => v,
        }
    }

    pub fn null() -> Value {
        Value::Null
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        cbor::encode(self)
    }

    /// Decodes deterministic CBOR, rejecting any other form.
    pub fn from_bytes(b: &[u8]) -> Option<Value> {
        cbor::decode(b)
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(entries) => entries.iter().find_map(|(k, v)| match k {
                Value::Text(t) if t == key.as_bytes() => Some(v),
                _ => None,
            }),
            _ => None,
        }
    }

    /// This map without `key`.
    pub fn without(&self, key: &str) -> Value {
        self.without_all(&[key])
    }

    pub fn without_all(&self, keys: &[&str]) -> Value {
        match self {
            Value::Map(entries) => Value::Map(
                entries
                    .iter()
                    .filter(|(k, _)| !matches!(k, Value::Text(t) if keys.iter().any(|key| t == key.as_bytes())))
                    .cloned()
                    .collect(),
            ),
            v => v.clone(),
        }
    }

    /// This map with `key` set to `value`.
    pub fn with(&self, key: &str, value: Value) -> Value {
        let mut entries = match self.without(key) {
            Value::Map(entries) => entries,
            _ => Vec::new(),
        };
        entries.push((Value::from(key), value));
        Value::Map(entries).sorted_top()
    }

    fn sorted_top(self) -> Value {
        match self {
            Value::Map(entries) => Value::Map(in_order(entries)),
            v => v,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_hash(&self) -> Option<[u8; 32]> {
        self.as_bytes().and_then(|b| b.try_into().ok())
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => std::str::from_utf8(t).ok(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Uint(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
}
