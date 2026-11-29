//! Egress enforcement: a hostile guest, or a hostile name server, must not widen what the policy allows.
mod dns;
mod hosts;
mod policy;
mod vm_host;
