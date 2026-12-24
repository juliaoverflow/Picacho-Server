//! Mutation fuzzing on stable Rust, for the parsers strangers feed. The
//! `fuzzed` tests run a few fixed cases each; README "Testing" has how to
//! run them for longer. Every case comes from one number, which is printed
//! when it fails.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Counts what each thread holds, to see memory out of proportion.
struct Counting;

thread_local! {
    static HELD: Cell<isize> = const { Cell::new(0) };
    static MOST: Cell<isize> = const { Cell::new(0) };
}

fn count(bytes: isize) {
    let _ = HELD.try_with(|h| {
        h.set(h.get() + bytes);
        let _ = MOST.try_with(|m| m.set(m.get().max(h.get())));
    });
}

// SAFETY: hands everything to the system's allocator as it came.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count(l.size() as isize);
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        count(l.size() as isize);
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        count(-(l.size() as isize));
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        count(size as isize - l.size() as isize);
        unsafe { System.realloc(p, l, size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// What `f` returns, and the most memory it held at once on this thread.
pub fn memory<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = HELD.get();
    MOST.set(before);
    let out = f();
    (out, (MOST.get() - before).max(0) as usize)
}

/// This thread's processor time: other builds on the machine don't count.
fn cpu() -> Duration {
    #[cfg(unix)]
    {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: writes the struct it's given.
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    }
    #[cfg(not(unix))]
    {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        START.get_or_init(Instant::now).elapsed()
    }
}

/// Runs `f` on input of `len` bytes, and fails if it takes memory or time
/// out of proportion to that: `per_byte` bytes for each, over 1 MiB, and
/// 2 µs for each, over 2 s.
pub fn bounded<T>(what: &str, len: usize, per_byte: usize, f: impl FnOnce() -> T) -> T {
    let start = cpu();
    let (out, held) = memory(f);
    let took = cpu() - start;
    assert!(held <= (1 << 20) + per_byte * len, "{what}: {held} bytes of memory for {len} of input");
    assert!(took <= Duration::from_secs(2) + Duration::from_micros(2) * len as u32, "{what}: {took:?} for {len} bytes");
    out
}

/// SplitMix64.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// Below `n`; 0 for 0.
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
    /// One time in `n`.
    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    pub fn pick<'a, T: ?Sized>(&mut self, from: &[&'a T]) -> &'a T {
        from[self.below(from.len())]
    }
    /// Mostly small, sometimes near `most`.
    pub fn size(&mut self, most: usize) -> usize {
        let within = self.below(most) + 1;
        self.below(within)
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn setting(name: &str) -> Option<u64> {
    std::env::var(format!("PICACHO_FUZZ_{name}")).ok()?.parse().ok()
}

/// Whether this is a long run, where cases may be larger.
pub fn long() -> bool {
    setting("SECONDS").is_some() || setting("CASE").is_some()
}

/// Runs `case` for `cases` fixed numbers, or as `PICACHO_FUZZ_*` says.
pub fn run(name: &str, cases: u64, case: impl Fn(&mut Rng) + Sync) {
    if let Some(n) = setting("CASE") {
        return case(&mut Rng::new(n));
    }
    let seconds = setting("SECONDS").map(Duration::from_secs);
    let first = match seconds {
        Some(_) => setting("SEED").unwrap_or_else(|| crate::util::now() as u64) << 32,
        None => 0,
    };
    let threads = if seconds.is_some() { setting("THREADS").unwrap_or(1) } else { 1 };
    let (next, failed) = (AtomicU64::new(first), AtomicBool::new(false));
    let running: Vec<AtomicU64> = (0..threads).map(|_| AtomicU64::new(u64::MAX)).collect();
    let work = |mine: &AtomicU64| {
        let start = cpu();
        while !failed.load(Ordering::Relaxed) {
            let n = next.fetch_add(1, Ordering::Relaxed);
            if seconds.map_or(n - first >= cases, |s| cpu() - start >= s) {
                break;
            }
            mine.store(n, Ordering::Relaxed);
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| case(&mut Rng::new(n))));
            if let Err(e) = ended {
                failed.store(true, Ordering::Relaxed);
                eprintln!("{name}: failed with PICACHO_FUZZ_CASE={n}");
                std::panic::resume_unwind(e);
            }
        }
        mine.store(u64::MAX, Ordering::Relaxed);
    };
    let Some(_) = seconds else { return work(&running[0]) };
    // A hang can't be caught, and a stack overflow ends the process: the
    // cases running are told from outside, and kept in a file.
    let notes = std::env::temp_dir().join(format!("picacho-fuzz-{name}-{}", std::process::id()));
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut last: Vec<(u64, Instant)> = vec![];
            while !done.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(50));
                last.resize(running.len(), (u64::MAX, Instant::now()));
                for (r, l) in running.iter().zip(&mut last) {
                    let n = r.load(Ordering::Relaxed);
                    if n != l.0 {
                        *l = (n, Instant::now());
                    } else if n != u64::MAX && l.1.elapsed() > Duration::from_secs(120) {
                        eprintln!("{name}: hangs with PICACHO_FUZZ_CASE={n}");
                        std::process::abort();
                    }
                }
                let now: Vec<String> = running.iter().map(|r| r.load(Ordering::Relaxed).to_string()).collect();
                let _ = std::fs::write(&notes, now.join("\n"));
            }
            let _ = std::fs::remove_file(&notes);
        });
        let workers: Vec<_> = running.iter().map(|r| s.spawn(|| work(r))).collect();
        let ended: Vec<_> = workers.into_iter().map(|w| w.join()).collect();
        done.store(true, Ordering::Relaxed);
        eprintln!("{name}: {} cases from {first}", next.load(Ordering::Relaxed) - first);
        for e in ended {
            if let Err(e) = e {
                std::panic::resume_unwind(e);
            }
        }
    });
}

/// Changes `b` a few times over: bytes, pieces, lines, and pieces of `with`
/// or of `words`.
pub fn mutate(r: &mut Rng, b: &mut Vec<u8>, words: &[&[u8]], with: &[&[u8]]) {
    for _ in 0..1 + r.size(8) {
        let at = r.below(b.len() + 1);
        let end = (at + r.size(64)).min(b.len());
        match r.below(12) {
            0 if at < b.len() => b[at] ^= 1 << r.below(8),
            1 if at < b.len() => b[at] = *[0, 1, 0x7f, 0x80, 0xff, b'\r', b'\n', b' ', b'"', b'\\', b'(', b'=', b'-', b':'].get(r.below(14)).unwrap_or(&0),
            2 => drop(b.drain(at..end)),
            3 => {
                let piece = b[at..end].to_vec();
                let to = r.below(b.len() + 1);
                b.splice(to..to, piece);
            }
            4 if r.one_in(4) => b.truncate(at),
            5 | 6 if !words.is_empty() => {
                let w = r.pick(words);
                let end = if r.one_in(2) { (at + w.len()).min(b.len()) } else { at };
                b.splice(at..end, w.iter().copied());
            }
            7 if !with.is_empty() => {
                let other = r.pick(with);
                let from = r.below(other.len() + 1);
                let to = (from + r.size(400)).min(other.len());
                b.splice(at..end, other[from..to].iter().copied());
            }
            8 | 9 => {
                // Whole lines: one left out, moved or doubled.
                let mut lines: Vec<Vec<u8>> = b.split_inclusive(|c| *c == b'\n').map(<[u8]>::to_vec).collect();
                if lines.len() > 1 {
                    let line = lines[r.below(lines.len())].clone();
                    if r.one_in(2) {
                        lines.remove(r.below(lines.len()));
                    }
                    lines.insert(r.below(lines.len() + 1), line);
                    *b = lines.concat();
                }
            }
            10 => {
                let n = 1 + r.size(4);
                let n = r.bytes(n);
                b.splice(at..end.min(at + n.len()), n);
            }
            // A number where there may be one.
            _ => {
                if let Some(i) = b[at..].iter().position(u8::is_ascii_digit) {
                    let n: &[u8] = r.pick(&[&b"0"[..], b"1", b"-1", b"255", b"65536", b"2147483648", b"9223372036854775807", b"18446744073709551616"]);
                    b.splice(at + i..at + i + 1, n.iter().copied());
                }
            }
        }
    }
}

/// A piece of `b`, or a few of `words`, over and over, up to `most` bytes:
/// what work that grows faster than its input shows on.
pub fn repeated(r: &mut Rng, b: &[u8], words: &[&[u8]], most: usize) -> Vec<u8> {
    let mut piece = vec![];
    if r.one_in(3) || words.is_empty() {
        let at = r.below(b.len());
        piece.extend_from_slice(&b[at..(at + 1 + r.size(24)).min(b.len())]);
    } else {
        for _ in 0..1 + r.below(4) {
            piece.extend_from_slice(r.pick(words));
        }
    }
    if piece.is_empty() {
        piece.push(b'x');
    }
    piece.repeat(most / piece.len())
}

/// What mail is made of, for `mutate`.
pub const MAIL: &[&[u8]] = &[
    b"\r\n", b"\r\n\r\n", b"\n", b"\r", b"\r\n ", b"\t", b" ", b":", b";", b",", b"\"", b"\\", b"(", b")", b"<", b">", b"@", b"=", b"a", b"--", b"--b", b"--b--", b"--\r\n", b"\r\n--b\r\n", b"\r\n--b--\r\n", b"=?", b"?=", b"=?utf-8?Q?", b"=?utf-8?B?",
    b"=?utf-8?Q?=C3=A9?=", b"\xc3\xa9", b"\xff", b"\0", b"Subject: ", b"From: ", b"Content-Type: multipart/mixed; boundary=b\r\n", b"Content-Type: message/rfc822\r\n", b"Content-Type: multipart/digest; boundary=\"b \"\r\n",
    b"Content-Type: text/html\r\n", b"Content-Transfer-Encoding: base64\r\n", b"Content-Transfer-Encoding: quoted-printable\r\n", b"Content-Disposition: attachment; filename=\"a.pdf\"\r\n", b"; charset=utf-16le", b"; filename*0*=utf-8''%C3", b"re:", b"[a]", b"(fwd)", b"[fwd:",
    b"Solicitation: ", b"a.b:C", b"List-Unsubscribe: <https://a.example/>\r\n", b"List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n", b"References: ", b"<a@b>", b"To: ", b"g: a@b.example;", b"&amp;", b"<style>", b"</style>", b"<p>",
];

const BOUNDARIES: &[&str] = &["b", "b", "bb", "b--", "--", "", "b b", "b ", "=_x", "é"];

fn header(r: &mut Rng, out: &mut Vec<u8>, top: bool) {
    const NAMES: &[&str] = &["Subject", "From", "To", "Cc", "Date", "Message-ID", "References", "Received", "MIME-Version", "Content-ID", "Content-Description", "X-A", "Original-Subject", "Reply-To", "x-a", "", "X B", "Resent-From", "Return-Path"];
    const VALUES: &[&str] = &[
        "Plans", "\"Boss\" <boss@example.org>", "a@b.example, \"Doe, J\" <j@x.example> (note)", "undisclosed-recipients:;", "Tue, 1 Jul 2025 10:00:00 +0200", "<1@x> <2@x>", "=?utf-8?B?R3LDvMOfZQ==?= =?iso-8859-1?Q?=E9?=", "Re: [list] fwd: x (fwd)", "é", "", " ", "long\r\n folded\r\n\tvalue", "1.0",
        "a@(\\", "x\r\ngarbage", "<", "(", "=?utf-8?Q?a",
    ];
    for _ in 0..if top { r.below(8) } else { r.below(3) } {
        if r.one_in(30) {
            out.extend_from_slice(b" ");
        }
        out.extend_from_slice(format!("{}:{}{}\r\n", r.pick(NAMES), r.pick(&["", " ", "  "]), r.pick(VALUES)).as_bytes());
    }
}

fn entity(r: &mut Rng, out: &mut Vec<u8>, depth: usize) {
    header(r, out, depth == 0);
    let charset = ["", "; charset=utf-8", "; charset=\"iso-8859-1\"", "; charset=x-none", "; charset=iso-2022-jp", "; format=flowed; delsp=yes"][r.below(6)];
    let name = ["", "; name=a.txt", "; name=\"a \\\"b\\\".com\"", "; name*=utf-8''%C3%A9%0D%0AX-A%3A%20b", "; name=\"=?utf-8?Q?=0D=0A?=\""][r.below(5)];
    let encoding = ["", "", "", "base64", "quoted-printable", "8bit", "x-none", "BINARY"][r.below(8)];
    let kind = if depth < 4 { r.below(10) } else { 9 };
    if !encoding.is_empty() {
        out.extend_from_slice(format!("Content-Transfer-Encoding: {encoding}\r\n").as_bytes());
    }
    if r.one_in(4) {
        out.extend_from_slice(format!("Content-Disposition: {}{}\r\n", r.pick(&["attachment", "inline", "\"", "x"]), name.replace("name", "filename")).as_bytes());
    }
    match kind {
        0..=4 => {
            let b = r.pick(BOUNDARIES);
            out.extend_from_slice(format!("Content-Type: multipart/{}; boundary={}\r\n\r\n", r.pick(&["mixed", "alternative", "digest", "related"]), if r.one_in(4) { b.to_string() } else { format!("\"{b}\"") }).as_bytes());
            if r.one_in(3) {
                out.extend_from_slice(b"pre\r\n");
            }
            for _ in 0..r.below(4) {
                out.extend_from_slice(format!("--{b}{}\r\n", r.pick(&["", "", "", " ", "\t "])).as_bytes());
                if !r.one_in(8) {
                    entity(r, out, depth + 1);
                }
                if !r.one_in(8) {
                    out.extend_from_slice(b"\r\n");
                }
            }
            if !r.one_in(5) {
                out.extend_from_slice(format!("--{b}--{}", r.pick(&["\r\n", "", "\r\nafter\r\n"])).as_bytes());
            }
        }
        5 | 6 => {
            out.extend_from_slice(b"Content-Type: message/rfc822\r\n\r\n");
            entity(r, out, depth + 1);
        }
        _ => {
            if !r.one_in(4) {
                out.extend_from_slice(format!("Content-Type: {}{charset}{name}\r\n", r.pick(&["text/plain", "text/plain", "text/html", "application/exe", "image/png", "TEXT/Plain", "text", "a/b/c"])).as_bytes());
            }
            if !r.one_in(12) {
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(r.pick(&[&b"hi"[..], b"", b"Caf=E9 =\r\n at noon", b"Y2Fmw6k=", b"\xe9\xff", b"--b", b"a\r\n--b\r\n\r\nb", b"\0", b"\x1b$B$\"\x1b(B", b"<p>x</p>", b"From x\r\n.\r\n"]));
        }
    }
}

/// A message, often broken: nested parts, with boundaries that are missing,
/// alike or empty.
pub fn mail(r: &mut Rng) -> Vec<u8> {
    let mut out = vec![];
    entity(r, &mut out, 0);
    if r.one_in(3) {
        let mut other = vec![];
        entity(r, &mut other, 0);
        mutate(r, &mut out, MAIL, &[&other]);
    }
    out
}
