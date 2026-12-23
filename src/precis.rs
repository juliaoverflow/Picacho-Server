//! Passwords as sign-in mechanisms prepare them: PRECIS's OpaqueString
//! profile (RFC 8265 4.2), and SASLprep (RFC 4013), which it replaces.
//!
//! OpaqueString keeps what was typed (NFC, any space as a space). SASLprep
//! folds compatibility characters too (NFKC: "½" to "1⁄2", "ﬁ" to "fi") and
//! drops invisible ones. New passwords are kept as OpaqueString. Older ones
//! were kept as typed, so a typed password is tried as it is first, then in
//! both forms (`forms`), and SCRAM keys are made for each (src/scram.rs).
//!
//! The rules follow the Picacho app's `sync/precis.rs` (same authors, same
//! MIT license): SCRAM works only where both sides prepare alike.
use icu_properties::props::{BinaryProperty, CanonicalCombiningClass, DefaultIgnorableCodePoint, EnumeratedProperty, GeneralCategory, HangulSyllableType, JoiningType, Script};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// The longest password prepared, in bytes: as long as one may be set
/// (`auth::check_password_strength`). Longer ones are taken as typed.
const MAX_LEN: usize = 1024;

/// RFC 8265 5: the rules are applied again until nothing changes, at most
/// this often after the first time.
const MAX_REAPPLIED: usize = 3;

/// The canonical combining class of viramas.
const VIRAMA: u8 = 9;

fn plain(password: &str) -> bool {
    password.bytes().all(|b| (b' '..=b'~').contains(&b)) || password.len() > MAX_LEN
}

/// The form a new password is kept in: OpaqueString, else SASLprep where
/// only that takes it, else as typed.
pub fn prepared(password: &str) -> Zeroizing<String> {
    opaque_string(password).or_else(|| saslprep(password)).unwrap_or_else(|| Zeroizing::new(password.to_owned()))
}

/// The different forms a typed password may have been kept in: as typed
/// first, then as OpaqueString and as SASLprep.
pub fn forms(password: &str) -> Vec<Zeroizing<String>> {
    let mut out = vec![Zeroizing::new(password.to_owned())];
    for form in [opaque_string(password), saslprep(password)].into_iter().flatten() {
        if !out.contains(&form) {
            out.push(form);
        }
    }
    out
}

/// OpaqueString's enforcement (RFC 8265 4.2.2); `None` for a password it
/// doesn't allow: an empty one, or one with a character outside PRECIS's
/// FreeformClass.
pub fn opaque_string(text: &str) -> Option<Zeroizing<String>> {
    let mut current = Zeroizing::new(text.to_owned());
    if plain(text) {
        return (!text.is_empty()).then_some(current);
    }
    for _ in 0..=MAX_REAPPLIED {
        if !freeform(&current) {
            return None;
        }
        let space = |c| if GeneralCategory::for_char(c) == GeneralCategory::SpaceSeparator { ' ' } else { c };
        let next: Zeroizing<String> = Zeroizing::new(current.chars().map(space).nfc().collect());
        if next == current {
            return Some(next);
        }
        current = next;
    }
    None
}

/// SASLprep (RFC 4013 2): mapping, NFKC, and the prohibited characters
/// refused; `None` for a password it doesn't allow, or leaves nothing of.
pub fn saslprep(text: &str) -> Option<Zeroizing<String>> {
    if plain(text) {
        return (!text.is_empty()).then(|| Zeroizing::new(text.to_owned()));
    }
    let mapped: Zeroizing<String> = Zeroizing::new(
        text.chars()
            // RFC 3454 B.1: mapped to nothing.
            .filter(|c| !matches!(*c, '\u{00AD}' | '\u{034F}' | '\u{1806}' | '\u{180B}'..='\u{180D}' | '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}'))
            // C.1.2: non-ASCII spaces as a space.
            .map(|c| if c.is_whitespace() && !c.is_ascii() { ' ' } else { c })
            .collect(),
    );
    let out: Zeroizing<String> = Zeroizing::new(mapped.nfkc().collect());
    let refused = |c: char| c.is_control() || matches!(c, '\u{E000}'..='\u{F8FF}' | '\u{FFF9}'..='\u{FFFD}');
    (!out.is_empty() && !out.chars().any(refused)).then_some(out)
}

/// Whether PRECIS's FreeformClass allows every character of `text`
/// (RFC 8264 4.3).
fn freeform(text: &str) -> bool {
    let chars = Zeroizing::new(text.chars().collect::<Vec<char>>());
    (0..chars.len()).all(|at| match derived(chars[at]) {
        Derived::Valid => true,
        Derived::Contextual => in_context(&chars, at),
        Derived::Disallowed => false,
    })
}

/// A character's derived property for the FreeformClass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Derived {
    /// PVALID or FREE_PVAL.
    Valid,
    /// CONTEXTJ or CONTEXTO.
    Contextual,
    /// DISALLOWED or UNASSIGNED.
    Disallowed,
}

/// RFC 8264 8's algorithm. The order matters.
fn derived(c: char) -> Derived {
    use GeneralCategory as Gc;
    // RFC 5892 2.6, included by RFC 8264 9.6.
    match c {
        '\u{DF}' | '\u{3C2}' | '\u{6FD}' | '\u{6FE}' | '\u{F0B}' | '\u{3007}' => return Derived::Valid,
        '\u{B7}' | '\u{375}' | '\u{5F3}' | '\u{5F4}' | '\u{30FB}' | '\u{660}'..='\u{669}' | '\u{6F0}'..='\u{6F9}' => return Derived::Contextual,
        '\u{640}' | '\u{7FA}' | '\u{302E}' | '\u{302F}' | '\u{3031}'..='\u{3035}' | '\u{303B}' => return Derived::Disallowed,
        _ => {}
    }
    let category = GeneralCategory::for_char(c);
    // Noncharacters are Unassigned too.
    if category == Gc::Unassigned {
        return Derived::Disallowed;
    }
    if c.is_ascii_graphic() {
        return Derived::Valid;
    }
    if matches!(c, '\u{200C}' | '\u{200D}') {
        return Derived::Contextual;
    }
    let old_jamo = matches!(HangulSyllableType::for_char(c), HangulSyllableType::LeadingJamo | HangulSyllableType::VowelJamo | HangulSyllableType::TrailingJamo);
    if old_jamo || DefaultIgnorableCodePoint::for_char(c) || category == Gc::Control {
        return Derived::Disallowed;
    }
    // HasCompat (9.17) makes a character FREE_PVAL whatever its category.
    if std::iter::once(c).nfkc().ne(std::iter::once(c)) {
        return Derived::Valid;
    }
    match category {
        Gc::Format | Gc::LineSeparator | Gc::ParagraphSeparator | Gc::PrivateUse | Gc::Surrogate => Derived::Disallowed,
        // Letters, marks, digits, spaces, symbols and punctuation.
        _ => Derived::Valid,
    }
}

/// Whether a character that needs a context has it (RFC 5892 Appendix A).
fn in_context(chars: &[char], at: usize) -> bool {
    let before = at.checked_sub(1).map(|i| chars[i]);
    let after = chars.get(at + 1).copied();
    let is = |c: Option<char>, script| c.is_some_and(|c| Script::for_char(c) == script);
    let after_virama = || before.is_some_and(|c| CanonicalCombiningClass::for_char(c).0 == VIRAMA);
    match chars[at] {
        '\u{200C}' => after_virama() || between_joined(chars, at),
        '\u{200D}' => after_virama(),
        '\u{B7}' => before == Some('l') && after == Some('l'),
        '\u{375}' => is(after, Script::Greek),
        '\u{5F3}' | '\u{5F4}' => is(before, Script::Hebrew),
        '\u{30FB}' => chars.iter().any(|c| [Script::Hiragana, Script::Katakana, Script::Han].contains(&Script::for_char(*c))),
        '\u{660}'..='\u{669}' => !chars.iter().any(|c| ('\u{6F0}'..='\u{6F9}').contains(c)),
        '\u{6F0}'..='\u{6F9}' => !chars.iter().any(|c| ('\u{660}'..='\u{669}').contains(c)),
        _ => false,
    }
}

/// RFC 5892 Appendix A.1: a non-joiner between letters that would join.
fn between_joined(chars: &[char], at: usize) -> bool {
    let joins = |c: &char| Some(JoiningType::for_char(*c)).filter(|j| *j != JoiningType::Transparent);
    let left = chars[..at].iter().rev().find_map(joins);
    let right = chars[at + 1..].iter().find_map(joins);
    matches!(left, Some(JoiningType::LeftJoining | JoiningType::DualJoining)) && matches!(right, Some(JoiningType::RightJoining | JoiningType::DualJoining))
}

#[cfg(test)]
#[path = "precis_tests.rs"]
mod tests;
