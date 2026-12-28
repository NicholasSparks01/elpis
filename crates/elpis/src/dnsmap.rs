//! What the guest's DNS lookups tell us about the addresses it later connects to.
//!
//! Hostname rules are only as good as the link between a connection's destination IP and a name, and DNS gives
//! no such link: one address serves many names, answers change, and a name can point anywhere. So the table
//! keeps *every* recent name per address (never "the" name), each with an expiry taken from the answer's TTL,
//! and the policy treats an address as covered by a name rule only if it would accept all of them
//! ([`crate::policy::Policy::decide_any`]). Only A records that belong to the question (the queried name or
//! its CNAME chain) are kept, and the table is bounded so a box can't grow it without limit.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// Shortest and longest time an answer is remembered. Many clients keep connecting to an address long after
/// its TTL, so very short TTLs are stretched; very long ones are capped so a stale name can't linger all day.
const MIN_LIFETIME: Duration = Duration::from_secs(300);
const MAX_LIFETIME: Duration = Duration::from_secs(3600);
/// Addresses tracked, and names kept per address. Beyond these the oldest entries go.
const MAX_ADDRS: usize = 4096;
const MAX_NAMES_PER_ADDR: usize = 16;
/// Answer records read per response (a real answer has a handful)
const MAX_RECORDS: usize = 64;

#[derive(Default)]
pub struct DnsMap {
    addrs: HashMap<Ipv4Addr, Vec<Entry>>,
}

struct Entry {
    name: String,
    expires: Instant,
    /// Last time an answer named this pair; the newest comes first in [`DnsMap::names`]
    seen: Instant,
}

impl DnsMap {
    /// Remember that `name` resolved to `ip`, for `ttl` seconds (clamped).
    pub fn learn(&mut self, ip: Ipv4Addr, name: &str, ttl: u32) {
        self.learn_at(ip, name, ttl, Instant::now());
    }

    fn learn_at(&mut self, ip: Ipv4Addr, name: &str, ttl: u32, now: Instant) {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            return;
        }
        let life = Duration::from_secs(u64::from(ttl)).clamp(MIN_LIFETIME, MAX_LIFETIME);
        if !self.addrs.contains_key(&ip) && self.addrs.len() >= MAX_ADDRS {
            self.make_room(now);
        }
        let entries = self.addrs.entry(ip).or_default();
        entries.retain(|e| e.expires > now);
        match entries.iter_mut().find(|e| e.name == name) {
            Some(e) => (e.expires, e.seen) = (now + life, now),
            None => {
                if entries.len() >= MAX_NAMES_PER_ADDR {
                    // Replace the least recently seen name
                    if let Some(i) = entries.iter().enumerate().min_by_key(|(_, e)| e.seen).map(|(i, _)| i) {
                        entries.remove(i);
                    }
                }
                entries.push(Entry { name, expires: now + life, seen: now });
            }
        }
    }

    /// Every unexpired name the guest resolved to `ip`, most recent first.
    pub fn names(&self, ip: Ipv4Addr) -> Vec<String> {
        self.names_at(ip, Instant::now())
    }

    fn names_at(&self, ip: Ipv4Addr, now: Instant) -> Vec<String> {
        let mut live: Vec<&Entry> = self.addrs.get(&ip).into_iter().flatten().filter(|e| e.expires > now).collect();
        live.sort_by_key(|e| std::cmp::Reverse(e.seen));
        live.into_iter().map(|e| e.name.clone()).collect()
    }

    /// Frees space for new addresses: expired entries first, and if the table is still full of live ones, the
    /// oldest eighth in one pass (so a flood of lookups costs one scan per [`MAX_ADDRS`]/8 of them, not one each).
    fn make_room(&mut self, now: Instant) {
        self.prune(now);
        if self.addrs.len() < MAX_ADDRS {
            return;
        }
        let mut by_age: Vec<(Instant, Ipv4Addr)> = self.addrs.iter().filter_map(|(a, e)| e.iter().map(|x| x.seen).max().map(|s| (s, *a))).collect();
        by_age.sort_unstable();
        for (_, a) in by_age.into_iter().take(MAX_ADDRS / 8) {
            self.addrs.remove(&a);
        }
    }

    fn prune(&mut self, now: Instant) {
        self.addrs.retain(|_, e| {
            e.retain(|x| x.expires > now);
            !e.is_empty()
        });
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.addrs.len()
    }
}

/// The addresses a DNS response gives for its question: the queried name and, for each A record that is the
/// queried name or reached from it through CNAMEs, the address and TTL. A records for any other owner are
/// ignored, so an answer can't attach an address to a name the guest didn't ask about.
pub fn answers(msg: &[u8]) -> Option<(String, Vec<(Ipv4Addr, u32)>)> {
    if msg.len() < 12 || msg[2] & 0x80 == 0 || msg[3] & 0x0f != 0 {
        return None; // not a response, or an error (NXDOMAIN, SERVFAIL...)
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12;
    let mut qname = String::new();
    for i in 0..qdcount {
        let (name, next) = dns_name(msg, off)?;
        if i == 0 {
            qname = name;
        }
        off = next.checked_add(4)?; // qtype + qclass
    }
    if qname.is_empty() {
        return None;
    }
    let mut cnames: Vec<(String, String)> = Vec::new();
    let mut addrs: Vec<(String, Ipv4Addr, u32)> = Vec::new();
    for _ in 0..ancount.min(MAX_RECORDS) {
        let Some((owner, next)) = dns_name(msg, off) else { break };
        let Some(rr) = msg.get(next..next + 10) else { break };
        let (rtype, ttl, rdlen) = (u16::from_be_bytes([rr[0], rr[1]]), u32::from_be_bytes([rr[4], rr[5], rr[6], rr[7]]), u16::from_be_bytes([rr[8], rr[9]]) as usize);
        let data = next + 10;
        let Some(end) = data.checked_add(rdlen).filter(|e| *e <= msg.len()) else { break };
        let owner = owner.trim_end_matches('.').to_ascii_lowercase();
        match rtype {
            1 if rdlen == 4 => addrs.push((owner, Ipv4Addr::new(msg[data], msg[data + 1], msg[data + 2], msg[data + 3]), ttl)),
            5 => {
                if let Some((target, _)) = dns_name(msg, data) {
                    cnames.push((owner, target.trim_end_matches('.').to_ascii_lowercase()));
                }
            }
            _ => {}
        }
        off = end;
    }
    // Names reachable from the question; records may come in any order, so iterate to a fixed point
    let mut chain = vec![qname.trim_end_matches('.').to_ascii_lowercase()];
    loop {
        let before = chain.len();
        for (from, to) in &cnames {
            if chain.contains(from) && !chain.contains(to) && chain.len() < MAX_RECORDS {
                chain.push(to.clone());
            }
        }
        if chain.len() == before {
            break;
        }
    }
    let found = addrs.into_iter().filter(|(owner, ..)| chain.contains(owner)).map(|(_, ip, ttl)| (ip, ttl)).collect();
    Some((chain[0].clone(), found))
}

/// Reads a (possibly compressed) DNS name at `off`; returns it and the offset just past it.
pub fn dns_name(msg: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    for _ in 0..64 {
        let len = *msg.get(off)? as usize;
        if len == 0 {
            return Some((labels.join("."), end.unwrap_or(off + 1)));
        }
        if len & 0xc0 == 0xc0 {
            let ptr = ((len & 0x3f) << 8) | *msg.get(off + 1)? as usize;
            end.get_or_insert(off + 2);
            off = ptr;
            continue;
        }
        labels.push(String::from_utf8_lossy(msg.get(off + 1..off + 1 + len)?).into_owned());
        off += 1 + len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn name_bytes(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// A response to a question for `q` with the given records: (owner, type, ttl, rdata)
    fn response(q: &str, rcode: u8, records: &[(&str, u16, u32, Vec<u8>)]) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80 | rcode, 0, 1, (records.len() >> 8) as u8, records.len() as u8, 0, 0, 0, 0];
        m.extend(name_bytes(q));
        m.extend([0, 1, 0, 1]);
        for (owner, ty, ttl, rdata) in records {
            m.extend(name_bytes(owner));
            m.extend(ty.to_be_bytes());
            m.extend([0, 1]);
            m.extend(ttl.to_be_bytes());
            m.extend((rdata.len() as u16).to_be_bytes());
            m.extend(rdata);
        }
        m
    }

    fn a(addr: &str) -> Vec<u8> {
        ip(addr).octets().to_vec()
    }

    #[test]
    fn a_record_for_the_question() {
        let m = response("API.example.com", 0, &[("API.example.com", 1, 60, a("203.0.113.5"))]);
        let (q, found) = answers(&m).unwrap();
        assert_eq!(q, "api.example.com");
        assert_eq!(found, [(ip("203.0.113.5"), 60)]);
    }

    #[test]
    fn cname_chain_is_followed_in_any_order() {
        // www -> cdn -> edge, with the A record listed before the CNAMEs that lead to it
        let m = response(
            "www.example.com",
            0,
            &[
                ("edge.cdn.test", 1, 30, a("198.51.100.9")),
                ("cdn.example.net", 5, 300, name_bytes("edge.cdn.test")),
                ("www.example.com", 5, 300, name_bytes("cdn.example.net")),
            ],
        );
        let (q, found) = answers(&m).unwrap();
        assert_eq!(q, "www.example.com"); // the policy sees the name the guest asked for, not the CNAME target
        assert_eq!(found, [(ip("198.51.100.9"), 30)]);
    }

    #[test]
    fn records_for_other_owners_are_ignored() {
        let m = response("a.example.com", 0, &[("a.example.com", 1, 60, a("203.0.113.1")), ("b.example.org", 1, 60, a("10.0.0.7")), ("unrelated.test", 1, 60, a("192.168.1.1"))]);
        let (_, found) = answers(&m).unwrap();
        assert_eq!(found, [(ip("203.0.113.1"), 60)]);
    }

    #[test]
    fn errors_queries_and_truncated_messages_teach_nothing() {
        assert!(answers(&response("a.example.com", 3, &[])).is_none()); // NXDOMAIN
        let mut query = response("a.example.com", 0, &[("a.example.com", 1, 60, a("1.2.3.4"))]);
        query[2] &= 0x7f; // a query, not a response
        assert!(answers(&query).is_none());
        let full = response("a.example.com", 0, &[("a.example.com", 1, 60, a("1.2.3.4"))]);
        for cut in 0..full.len() {
            let _ = answers(&full[..cut]); // must not panic
        }
        // a record claiming more data than the message has is dropped
        let mut bad = full.clone();
        let n = bad.len();
        bad[n - 5] = 0xff;
        assert!(answers(&bad).unwrap().1.is_empty());
    }

    #[test]
    fn compression_loops_end() {
        let mut m = vec![0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        m.extend([0xc0, 12, 0, 1, 0, 1]); // the question's name points at itself
        assert!(answers(&m).is_none());
    }

    #[test]
    fn one_address_keeps_every_name() {
        let t = Instant::now();
        let mut map = DnsMap::default();
        map.learn_at(ip("203.0.113.5"), "api.example.com", 60, t);
        map.learn_at(ip("203.0.113.5"), "Other.Example.org.", 60, t + Duration::from_secs(1));
        assert_eq!(map.names_at(ip("203.0.113.5"), t + Duration::from_secs(2)), ["other.example.org", "api.example.com"]);
        assert!(map.names_at(ip("203.0.113.6"), t).is_empty());
    }

    #[test]
    fn answers_expire_with_a_floor_and_a_ceiling() {
        let t = Instant::now();
        let mut map = DnsMap::default();
        map.learn_at(ip("1.1.1.1"), "short.test", 0, t);
        map.learn_at(ip("1.1.1.1"), "long.test", 86_400, t);
        let min = MIN_LIFETIME.as_secs();
        assert_eq!(map.names_at(ip("1.1.1.1"), t + Duration::from_secs(min - 1)).len(), 2);
        assert_eq!(map.names_at(ip("1.1.1.1"), t + Duration::from_secs(min + 1)), ["long.test"]);
        assert!(map.names_at(ip("1.1.1.1"), t + MAX_LIFETIME + Duration::from_secs(1)).is_empty());
    }

    #[test]
    fn a_repeat_answer_refreshes_instead_of_duplicating() {
        let t = Instant::now();
        let mut map = DnsMap::default();
        map.learn_at(ip("1.1.1.1"), "a.test", 60, t);
        map.learn_at(ip("1.1.1.1"), "a.test", 60, t + MIN_LIFETIME - Duration::from_secs(1));
        assert_eq!(map.names_at(ip("1.1.1.1"), t + MIN_LIFETIME + Duration::from_secs(10)), ["a.test"]);
    }

    #[test]
    fn the_table_is_bounded() {
        let t = Instant::now();
        let mut map = DnsMap::default();
        for i in 0..40 {
            map.learn_at(ip("1.1.1.1"), &format!("n{i}.test"), 60, t + Duration::from_millis(i));
        }
        let names = map.names_at(ip("1.1.1.1"), t + Duration::from_secs(1));
        assert_eq!(names.len(), MAX_NAMES_PER_ADDR);
        assert_eq!(names[0], "n39.test"); // the newest survive
        for i in 0..(MAX_ADDRS as u32 + 100) {
            map.learn_at(Ipv4Addr::from(0x0a00_0000 + i), "x.test", 60, t + Duration::from_secs(2) + Duration::from_millis(u64::from(i)));
        }
        assert!(map.len() <= MAX_ADDRS && map.len() > MAX_ADDRS - MAX_ADDRS / 8, "{}", map.len());
        assert_eq!(map.names_at(Ipv4Addr::from(0x0a00_0000 + MAX_ADDRS as u32 + 99), t + Duration::from_secs(10)), ["x.test"]);
    }
}
