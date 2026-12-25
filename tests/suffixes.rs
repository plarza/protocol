//! What is a registrable domain, against the library whose rules `aza` holds as hashes.
use aza::handle::is_handle;

fn agree(name: &str) {
    let expected = aza::certificate::is_app_id(name) && psl::domain_str(name) == Some(name);
    assert_eq!(is_handle(name), expected, "{name}");
}

#[test]
fn every_rule_is_read_as_the_public_suffix_list_reads_it() {
    let lock = std::fs::read_to_string("Cargo.lock").unwrap();
    assert!(lock.contains("name = \"psl\"\nversion = \"2.1.267\""));
    let registry = std::process::Command::new("cargo").args(["metadata", "--format-version", "1"]).output().unwrap();
    let metadata: serde_json::Value = serde_json::from_slice(&registry.stdout).unwrap();
    let psl = metadata["packages"].as_array().unwrap().iter().find(|p| p["name"] == "psl").unwrap();
    let folder = std::path::Path::new(psl["manifest_path"].as_str().unwrap()).parent().unwrap();
    let rules = std::fs::read_to_string(folder.join("data/rules.txt")).unwrap();
    assert!(rules.lines().count() > 10_000);
    for rule in rules.lines() {
        let rule = rule.trim_start_matches('!');
        for start in ["a", "b.a", "c.b.a"] {
            agree(&rule.replace('*', start));
            agree(&format!("{start}.{}", rule.trim_start_matches("*.")));
            agree(&format!("{start}.{}", rule.replace('*', "x")));
        }
    }
    for name in ["sidny.me", "blog.sidny.me", "example.com.au", "com.au", "au", "x.nonsense", "y.x.nonsense", "www.ck"]
    {
        agree(name);
    }
}
