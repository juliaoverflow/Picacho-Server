//! Applying a unified diff to a file's content, for PATCH at the write URL
//! (filenode_write.rs). By draft-ietf-jmap-filenode-22 §5.3 it applies
//! exactly or not at all. The offsets §5.3 allows aren't tried: where the
//! same lines come twice, a hunk could land on the wrong ones.
use std::iter::Peekable;

#[derive(Debug, PartialEq)]
pub enum Failed {
    /// It isn't a diff of one file.
    Malformed(&'static str),
    /// Its lines aren't where it says.
    Conflict,
    /// The result would be over the limit.
    TooLarge,
}

/// Where a hunk starts in the old content (from 1), and how many lines it
/// has there and in the new.
#[derive(Debug, PartialEq)]
struct Hunk {
    start: u64,
    old: u64,
    new: u64,
}

fn hunk(line: &[u8]) -> Option<Hunk> {
    let text = std::str::from_utf8(line.get(..line.len().min(200))?).unwrap_or_else(|e| std::str::from_utf8(&line[..e.valid_up_to()]).unwrap_or(""));
    // After the second `@@` comes a title.
    let (ranges, _) = text.strip_prefix("@@ -")?.split_once(" @@")?;
    let (old, new) = ranges.split_once(" +")?;
    let number = |s: &str| s.bytes().all(|b| b.is_ascii_digit()).then(|| s.parse::<u64>().ok()).flatten();
    let range = |s: &str| match s.split_once(',') {
        Some((start, count)) => Some((number(start)?, number(count)?)),
        None => Some((number(s)?, 1)),
    };
    let ((start, old), (_, new)) = (range(old)?, range(new)?);
    // Only a hunk without old lines follows "line 0".
    (start > 0 || old == 0).then_some(Hunk { start, old, new })
}

struct Output {
    data: Vec<u8>,
    max: usize,
}

impl Output {
    fn push(&mut self, line: &[u8]) -> Result<(), Failed> {
        // Only the last line has no line break.
        if self.data.last().is_some_and(|b| *b != b'\n') {
            return Err(Failed::Conflict);
        }
        if self.data.len() + line.len() > self.max {
            return Err(Failed::TooLarge);
        }
        self.data.extend_from_slice(line);
        Ok(())
    }
}

/// A hunk line's text, without its line break where the next line says it
/// has none (`\ No newline at end of file`).
fn text<'a>(line: &'a [u8], rest: &mut Peekable<impl Iterator<Item = &'a [u8]>>) -> Result<&'a [u8], Failed> {
    let Some(bare) = line.strip_suffix(b"\n") else { return Err(Failed::Malformed("The diff ends within a line")) };
    Ok(match rest.next_if(|l| l.starts_with(b"\\")) {
        Some(_) => &bare[1..],
        None => &line[1..],
    })
}

/// `base` changed by `diff`, at most `max` bytes of it.
pub fn apply(base: &[u8], diff: &[u8], max: usize) -> Result<Vec<u8>, Failed> {
    let mut old = base.split_inclusive(|b| *b == b'\n');
    let mut lines = diff.split_inclusive(|b| *b == b'\n').peekable();
    // File names, and what tools write above them.
    while lines.next_if(|l| !l.starts_with(b"@@ -")).is_some() {}
    let mut out = Output { data: Vec::with_capacity(base.len().min(max)), max };
    let (mut at, mut hunks) = (0, 0);
    while let Some(line) = lines.next() {
        let Some(mut h) = hunk(line) else { return Err(Failed::Malformed("The diff has something else than hunks of one file")) };
        // A hunk without old lines goes after the line it names.
        let from = if h.old == 0 { h.start } else { h.start - 1 };
        if from < at {
            return Err(Failed::Malformed("The hunks aren't in order"));
        }
        while at < from {
            out.push(old.next().ok_or(Failed::Conflict)?)?;
            at += 1;
        }
        while h.old > 0 || h.new > 0 {
            let short = Failed::Malformed("A hunk has fewer lines than it says");
            let Some(line) = lines.next() else { return Err(short) };
            let (was, is) = match line[0] {
                b' ' => (true, true),
                b'-' => (true, false),
                b'+' => (false, true),
                _ => return Err(short),
            };
            if (was && h.old == 0) || (is && h.new == 0) {
                return Err(Failed::Malformed("A hunk has other lines than it says"));
            }
            let text = text(line, &mut lines)?;
            if was {
                if old.next() != Some(text) {
                    return Err(Failed::Conflict);
                }
                at += 1;
                h.old -= 1;
            }
            if is {
                out.push(text)?;
                h.new -= 1;
            }
        }
        hunks += 1;
    }
    if hunks == 0 {
        return Err(Failed::Malformed("The diff has no hunks"));
    }
    for line in old {
        out.push(line)?;
    }
    Ok(out.data)
}

#[cfg(test)]
#[path = "unified_diff_tests.rs"]
mod tests;
