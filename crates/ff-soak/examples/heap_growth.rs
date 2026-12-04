//! Memory-creep check for long soaks: is the slow rise in resident memory live heap (a leak or
//! an unbounded structure) or allocator overhead? The example runs the soak under jemalloc and
//! prints, every 30 virtual seconds, the bytes the program holds (`allocated`), the pages the
//! allocator holds (`resident`) and the process RSS. A leak shows up as `allocated` rising;
//! fragmentation shows up as `resident` rising while `allocated` stays flat.
//!
//! `cargo run --release -p ff-soak --example heap_growth -- [load_seconds] [seed]`

use ff_soak::{Soak, SoakConfig};
use tikv_jemalloc_ctl::{epoch, stats};

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let load_s: u64 = args.first().and_then(|s| s.parse().ok()).unwrap_or(300);
    let seed: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0x5eed);
    let mut s = Soak::new(SoakConfig {
        seed,
        load_ms: load_s * 1_000,
        ..SoakConfig::default()
    });
    println!("virtual_s,allocated_bytes,resident_bytes,rss_bytes,committed_requests");
    let mut next = 0;
    while !s.done() {
        s.step();
        if s.elapsed_ms >= next {
            epoch::advance().expect("jemalloc epoch");
            println!(
                "{},{},{},{},{}",
                s.elapsed_ms / 1_000,
                stats::allocated::read().expect("allocated"),
                stats::resident::read().expect("resident"),
                ff_soak::rss_bytes().unwrap_or(0),
                s.committed_requests
            );
            next += 30_000;
        }
    }
    eprintln!("violations {}", s.violations.total());
}
