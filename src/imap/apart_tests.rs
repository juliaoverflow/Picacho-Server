use super::*;
use std::time::Instant;

fn shell(script: &str, time: Duration) -> Result<Vec<u8>, &'static str> {
    run_program(Command::new("/bin/sh").args(["-c", script]), b"a picture", time)
}

#[test]
fn only_whole_answers_count() {
    let long = Duration::from_secs(10);
    let ok = |script| shell(script, long);
    assert_eq!(ok("cat >/dev/null; printf '\\0\\0\\0\\0\\0\\0\\0\\0\\3abc'"), Ok(b"abc".to_vec()));
    // Cut short, too much, nothing, a crash.
    for script in ["printf '\\0\\0\\0\\0\\0\\0\\0\\0\\3ab'", "printf '\\0\\0\\0\\0\\0\\0\\0\\0\\3abcd'", "printf '\\0\\0'", "", "kill -9 $$"] {
        assert_eq!(ok(script), Err(DAMAGED), "{script}");
    }
    assert_eq!(ok("printf '\\005\\0\\0\\0\\0\\0\\0\\0\\0'"), Err(svg::TEXT));
    assert_eq!(ok("printf '\\377\\0\\0\\0\\0\\0\\0\\0\\0'"), Err(DAMAGED));
    assert_eq!(ok("cat /dev/zero"), Err("The result is too large."));
}

#[test]
fn a_stuck_process_is_stopped() {
    let start = Instant::now();
    // The second closes its output, but stays.
    assert_eq!(shell("exec sleep 60", Duration::from_millis(200)), Err(TOO_LONG));
    assert_eq!(shell("exec sleep 60 >&-", Duration::from_secs(10)), Err(DAMAGED));
    assert!(start.elapsed() < Duration::from_secs(9));
}

#[test]
fn the_process_gets_no_environment() {
    assert!(std::env::var_os("PATH").is_some());
    let out = shell("cat >/dev/null; n=$(/usr/bin/env | grep -cv -e '^PWD=' -e '^SHLVL=' -e '^_='); printf '\\0\\0\\0\\0\\0\\0\\0\\0\\1%s' \"$n\"", Duration::from_secs(10));
    assert_eq!(out, Ok(b"0".to_vec()));
}

#[test]
fn a_missing_program_isnt_the_pictures_fault() {
    assert_eq!(run_program(&mut Command::new("/nowhere/picacho"), b"", Duration::from_secs(1)), Err(BUSY));
    // This one starts, here the tests' own program, and gives no answer.
    assert_eq!(run_program(Command::new(this_program().unwrap()).arg("--list"), b"", Duration::from_secs(10)), Err(DAMAGED));
    assert!(REFUSALS.iter().all(|r| *r != BUSY && *r != TOO_LONG));
}
