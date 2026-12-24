//! SVG and AVIF pictures (svg.rs, avif.rs) are read in a process of their
//! own: this program, started again for one picture. A small SVG can ask for
//! hours of drawing, which a thread can't be stopped at, and the AV1 decoder
//! aborts its process on damaged pictures (memorysafety/rav1d#1497). Here
//! that ends one conversion and not the server. The process gets no
//! environment, and can't open files or connections or start others.
use super::{avif, picture, svg};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{mpsc, OnceLock};
use std::time::Duration;

/// The first argument that makes the program do this (main.rs).
pub const COMMAND: &str = "convert-picture";
/// Largest result, and the most memory and time one may take.
const MAX_OUTPUT: u64 = 32 << 20;
#[cfg(unix)]
const MEMORY: u64 = 1 << 30;
const TIME: Duration = Duration::from_secs(12);

pub const BUSY: &str = "The server is busy.";
const DAMAGED: &str = "This picture can't be read.";
const TOO_LONG: &str = "This picture takes too long to convert.";
/// What the process may answer, by number: nothing it writes is taken for
/// text, as a hostile picture may have got the better of it.
const REFUSALS: [&str; 9] = [
    DAMAGED,
    picture::TOO_LARGE,
    picture::DAMAGED,
    picture::UNWRITABLE,
    svg::TEXT,
    svg::OUTSIDE,
    avif::GRID,
    avif::HDR,
    avif::COLORS,
];
/// Before a result: a number (0, or one more than a refusal's) and its length.
const HEAD: usize = 9;

static PROGRAM: OnceLock<PathBuf> = OnceLock::new();

/// Sets the program that answers to `COMMAND`. Without one, these pictures
/// aren't converted.
pub fn set_program(path: PathBuf) {
    let _ = PROGRAM.set(path);
}

/// The running program, also after an upgrade replaced its file.
pub fn this_program() -> std::io::Result<PathBuf> {
    if cfg!(target_os = "linux") { Ok("/proc/self/exe".into()) } else { std::env::current_exe() }
}

/// Whether pictures of this type are read apart.
pub fn reads(from: &str) -> bool {
    matches!(from, "image/svg+xml" | "image/avif")
}

/// Whether the picture can be converted, as far as can be told without
/// decoding it.
pub fn check(body: &[u8], from: &str) -> Result<(), &'static str> {
    run(body, &[from, "-", "0", "0"]).map(|_| ())
}

/// `picture::convert`, sides checked. 0 is any size.
pub fn convert(body: &[u8], from: &str, to: &str, x: u32, y: u32) -> Result<Vec<u8>, &'static str> {
    run(body, &[from, to, &x.to_string(), &y.to_string()])
}

fn run(body: &[u8], args: &[&str]) -> Result<Vec<u8>, &'static str> {
    let program = PROGRAM.get().ok_or(BUSY)?;
    run_program(Command::new(program).arg(COMMAND).args(args), body, TIME)
}

fn run_program(command: &mut Command, body: &[u8], time: Duration) -> Result<Vec<u8>, &'static str> {
    let mut child = command
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // What a decoder says may quote the picture.
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            tracing::warn!("the picture converter doesn't start: {e}");
            BUSY
        })?;
    let (stdin, stdout) = (child.stdin.take(), child.stdout.take());
    let answer = std::thread::scope(|s| {
        let (tx, rx) = mpsc::channel();
        // Its end is what tells the process it has the whole picture.
        s.spawn(move || stdin.map(|mut i| i.write_all(body)));
        s.spawn(move || {
            let mut out = vec![];
            let read = stdout.map(|o| o.take(HEAD as u64 + MAX_OUTPUT + 1).read_to_end(&mut out));
            let _ = tx.send(matches!(read, Some(Ok(_))).then_some(out));
        });
        let answer = rx.recv_timeout(time);
        // Closes both pipes, so the threads end too.
        let _ = child.kill();
        let _ = child.wait();
        answer
    });
    let Ok(answer) = answer else { return Err(TOO_LONG) };
    let answer = answer.ok_or(DAMAGED)?;
    // Nothing, or not all of it: it crashed, or hit a limit.
    let (head, data) = answer.split_at_checked(HEAD).ok_or(DAMAGED)?;
    match head[0] {
        0 if head[1..] == (data.len() as u64).to_be_bytes() => Ok(answer[HEAD..].to_vec()),
        0 if data.len() as u64 > MAX_OUTPUT => Err("The result is too large."),
        0 => Err(DAMAGED),
        n => Err(REFUSALS.get(n as usize - 1).copied().unwrap_or(DAMAGED)),
    }
}

/// The process itself: a picture on standard input, the answer on standard
/// output.
pub fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(2).collect();
    confine();
    let mut body = vec![];
    let result = match (&args[..], std::io::stdin().lock().read_to_end(&mut body)) {
        ([from, to, x, y], Ok(_)) => match (x.parse(), y.parse()) {
            (Ok(x), Ok(y)) => answer(&body, from, to, x, y),
            _ => Err(DAMAGED),
        },
        _ => Err(DAMAGED),
    };
    let (number, data) = match result {
        Ok(data) => (0, data),
        Err(why) => (1 + REFUSALS.iter().position(|r| *r == why).unwrap_or(0) as u8, vec![]),
    };
    let mut out = std::io::stdout().lock();
    let written = out.write_all(&[number]).and_then(|_| out.write_all(&(data.len() as u64).to_be_bytes())).and_then(|_| out.write_all(&data)).and_then(|_| out.flush());
    if written.is_ok() { std::process::ExitCode::SUCCESS } else { std::process::ExitCode::FAILURE }
}

/// What the process does, `to` being "-" for `check`.
fn answer(body: &[u8], from: &str, to: &str, x: u32, y: u32) -> Result<Vec<u8>, &'static str> {
    let side = |n| if n == 0 { None } else { Some(n) };
    match (from, to) {
        ("image/svg+xml", "-") => svg::read(body).map(|_| vec![]),
        ("image/svg+xml", _) => picture::write(svg::draw(&svg::read(body)?, side(x), side(y))?, None, to),
        ("image/avif", "-") => avif::check(body).map(|_| vec![]),
        ("image/avif", _) => {
            let (picture, profile) = avif::decode(body)?;
            picture::write(picture::fit(picture, side(x), side(y)), profile, to)
        }
        _ => Err(DAMAGED),
    }
}

/// Limits a process may lower but not raise again. The time is a backstop,
/// for when the server that would stop it is gone.
#[cfg(unix)]
fn confine() {
    // Where memory runs out, this goes before the server does.
    #[cfg(target_os = "linux")]
    let _ = std::fs::write("/proc/self/oom_score_adj", "1000");
    // The address space holds the program too; only Linux counts data alone.
    #[cfg(target_os = "linux")]
    let memory = libc::RLIMIT_DATA;
    #[cfg(not(target_os = "linux"))]
    let memory = libc::RLIMIT_AS;
    let limits = [(memory, MEMORY), (libc::RLIMIT_CPU, TIME.as_secs() + 1), (libc::RLIMIT_CORE, 0), (libc::RLIMIT_FSIZE, 0), (libc::RLIMIT_NOFILE, 0), (libc::RLIMIT_NPROC, 0)];
    for (what, most) in limits {
        let limit = libc::rlimit { rlim_cur: most as _, rlim_max: most as _ };
        // SAFETY: reads the struct it's given.
        unsafe { libc::setrlimit(what, &limit) };
    }
}

#[cfg(not(unix))]
fn confine() {}

#[cfg(all(test, unix))]
#[path = "apart_tests.rs"]
mod tests;
