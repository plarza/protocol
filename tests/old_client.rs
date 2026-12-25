//! The client library as last released (AzaKit 0.5), against this node: its own end-to-end tests,
//! unchanged but for the crate's name, so what apps still using it do goes on as before. But one:
//! it can't move an identity to another node any more.
#[path = "old/approvals.rs"]
mod approvals;
#[path = "old/hosted.rs"]
mod hosted;
#[path = "old/node_api.rs"]
mod node_api;
#[path = "old/persistence.rs"]
mod persistence;
#[path = "old/walkthrough.rs"]
mod walkthrough;
