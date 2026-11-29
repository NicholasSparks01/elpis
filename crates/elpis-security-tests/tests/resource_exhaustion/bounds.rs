//! The bounded structures the network stack and the event stream are built on.

use elpis::dnsmap::{DnsMap, answers};
use elpis::eventbus::{ElpisEvent, EventBus};
use elpis_security_tests::dns;
use std::net::Ipv4Addr;

#[test]
fn a_guest_that_resolves_endless_names_cannot_grow_the_dns_table_without_limit() {
    let mut map = DnsMap::default();
    // 100,000 lookups, each for a new name at a new address
    for i in 0..100_000u32 {
        let ip = Ipv4Addr::from(0x0100_0000u32.wrapping_add(i));
        let name = format!("n{i}.attacker.test");
        let msg = dns::response(&name, &[(&name, dns::A, 3600, ip.octets().to_vec())]);
        let (q, found) = answers(&msg).unwrap();
        for (ip, ttl) in found {
            map.learn(ip, &q, ttl);
        }
    }
    let remembered = (0..100_000u32).filter(|i| !map.names(Ipv4Addr::from(0x0100_0000u32.wrapping_add(*i))).is_empty()).count();
    assert!(remembered <= 4096, "the table holds {remembered} addresses");
    assert!(remembered > 3000, "it should still remember the recent ones ({remembered})");
    assert!(!map.names(Ipv4Addr::from(0x0100_0000u32.wrapping_add(99_999))).is_empty(), "the newest answer must be there");
}

#[test]
fn one_address_cannot_collect_unlimited_names() {
    let mut map = DnsMap::default();
    let ip: Ipv4Addr = "203.0.113.5".parse().unwrap();
    for i in 0..10_000 {
        map.learn(ip, &format!("tenant{i}.shared.test"), 60);
    }
    assert!(map.names(ip).len() <= 16);
}

#[test]
fn a_slow_event_reader_cannot_make_the_host_buffer_without_limit() {
    let bus = EventBus::new("mybox");
    let _never_read = bus.subscribe();
    for i in 0..200_000u32 {
        bus.emit(ElpisEvent::BoxExited { status: u64::from(i) });
    }
    assert!(bus.recent().len() <= 256);
    assert!(_never_read.dropped() > 150_000, "events past the queue should be dropped, not held ({} dropped)", _never_read.dropped());
}

#[test]
fn the_event_file_cannot_fill_the_disk() {
    let work = elpis_security_tests::temp_dir("events-disk").join("mybox");
    std::fs::create_dir_all(work.join("state")).unwrap();
    let bus = EventBus::for_box(&work);
    let big = "x".repeat(100_000);
    for _ in 0..200 {
        bus.emit(ElpisEvent::BoxCreated { source: big.clone() });
    }
    let sizes: u64 = std::fs::read_dir(work.join("state")).unwrap().flatten().map(|e| e.metadata().map_or(0, |m| m.len())).sum();
    assert!(sizes <= 2 * elpis::eventbus::MAX_LOG_BYTES + 200_000, "{sizes} bytes of events on disk");
}
