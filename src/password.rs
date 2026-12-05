//! Password strength estimate. The password is analysed locally and never printed or stored.

const COMMON: &[&str] = &[
    "123456",
    "password",
    "12345678",
    "qwerty",
    "123456789",
    "12345",
    "1234",
    "111111",
    "1234567",
    "dragon",
    "123123",
    "baseball",
    "abc123",
    "football",
    "monkey",
    "letmein",
    "shadow",
    "master",
    "666666",
    "qwertyuiop",
    "123321",
    "mustang",
    "1234567890",
    "michael",
    "654321",
    "superman",
    "1qaz2wsx",
    "7777777",
    "121212",
    "000000",
    "qazwsx",
    "123qwe",
    "killer",
    "trustno1",
    "jordan",
    "jennifer",
    "zxcvbnm",
    "asdfgh",
    "hunter",
    "buster",
    "soccer",
    "harley",
    "batman",
    "andrew",
    "tigger",
    "sunshine",
    "iloveyou",
    "2000",
    "charlie",
    "robert",
    "thomas",
    "hockey",
    "ranger",
    "daniel",
    "starwars",
    "klaster",
    "112233",
    "george",
    "computer",
    "michelle",
    "jessica",
    "pepper",
    "1111",
    "zxcvbn",
    "555555",
    "11111111",
    "131313",
    "freedom",
    "777777",
    "pass",
    "maggie",
    "159753",
    "aaaaaa",
    "ginger",
    "princess",
    "joshua",
    "cheese",
    "amanda",
    "summer",
    "love",
    "ashley",
    "nicole",
    "chelsea",
    "biteme",
    "matthew",
    "access",
    "yankees",
    "987654321",
    "dallas",
    "austin",
    "thunder",
    "taylor",
    "matrix",
    "admin",
    "welcome",
    "login",
    "passw0rd",
    "p@ssw0rd",
    "password1",
    "qwerty123",
    "admin123",
    "rahasia",
    "sayang",
    "bismillah",
];

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Rating {
    VeryWeak,
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

impl Rating {
    pub fn label(self) -> &'static str {
        match self {
            Rating::VeryWeak => "very weak",
            Rating::Weak => "weak",
            Rating::Fair => "fair",
            Rating::Strong => "strong",
            Rating::VeryStrong => "very strong",
        }
    }
}

#[derive(Debug)]
pub struct Report {
    pub length: usize,
    pub charset: u32,
    pub entropy_bits: f64,
    pub rating: Rating,
    pub warnings: Vec<String>,
}

fn charset_size(pw: &str) -> u32 {
    let mut n = 0;
    if pw.chars().any(|c| c.is_ascii_lowercase()) {
        n += 26;
    }
    if pw.chars().any(|c| c.is_ascii_uppercase()) {
        n += 26;
    }
    if pw.chars().any(|c| c.is_ascii_digit()) {
        n += 10;
    }
    if pw.chars().any(|c| c.is_ascii_punctuation() || c == ' ') {
        n += 33;
    }
    if !pw.is_ascii() {
        n += 100;
    }
    n
}

/// True if the password contains a run like "abcd", "4321" or "qwer" of `min` chars.
fn has_sequence(pw: &str, min: usize) -> bool {
    let rows = [
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
    ];
    let lower = pw.to_lowercase();
    let chars: Vec<char> = lower.chars().collect();
    if chars.len() < min {
        return false;
    }
    chars.windows(min).any(|w| {
        let s: String = w.iter().collect();
        let r: String = w.iter().rev().collect();
        rows.iter().any(|row| row.contains(&s) || row.contains(&r))
    })
}

fn has_repeats(pw: &str, min: usize) -> bool {
    let chars: Vec<char> = pw.chars().collect();
    chars.windows(min).any(|w| w.iter().all(|&c| c == w[0]))
}

pub fn analyze(pw: &str) -> Report {
    let length = pw.chars().count();
    let charset = charset_size(pw);
    let mut entropy = if charset == 0 {
        0.0
    } else {
        length as f64 * (charset as f64).log2()
    };
    let mut warnings = Vec::new();

    let lower = pw.to_lowercase();
    if COMMON.contains(&lower.as_str()) {
        warnings.push("appears in lists of very common passwords".to_string());
        entropy = entropy.min(10.0);
    } else if COMMON.iter().any(|c| c.len() >= 5 && lower.contains(c)) {
        warnings.push("contains a very common password".to_string());
        entropy *= 0.6;
    }
    if has_sequence(pw, 4) {
        warnings.push(
            "contains a keyboard or alphabet/number sequence (like abcd, 1234, qwer)".to_string(),
        );
        entropy *= 0.8;
    }
    if has_repeats(pw, 3) {
        warnings.push("contains repeated characters (like aaa)".to_string());
        entropy *= 0.85;
    }
    if length < 12 {
        warnings.push("shorter than 12 characters; length matters more than symbols".to_string());
    }
    if pw.chars().all(|c| c.is_ascii_digit()) && length > 0 {
        warnings.push("digits only".to_string());
    }

    let rating = match entropy {
        e if e < 28.0 => Rating::VeryWeak,
        e if e < 40.0 => Rating::Weak,
        e if e < 60.0 => Rating::Fair,
        e if e < 80.0 => Rating::Strong,
        _ => Rating::VeryStrong,
    };
    Report {
        length,
        charset,
        entropy_bits: (entropy * 10.0).round() / 10.0,
        rating,
        warnings,
    }
}

/// Rough offline-attack time at 10 billion guesses/second (fast GPU rig vs a fast hash).
pub fn crack_time(entropy_bits: f64) -> String {
    let guesses = 2f64.powf(entropy_bits) / 2.0;
    let secs = guesses / 1e10;
    let units = [
        (31_536_000.0 * 1e6, "million+ years"),
        (31_536_000.0, "years"),
        (86_400.0, "days"),
        (3_600.0, "hours"),
        (60.0, "minutes"),
    ];
    if secs < 1.0 {
        return "instantly".to_string();
    }
    for (size, name) in units {
        if secs >= size {
            let v = secs / size;
            return if name == "million+ years" {
                "over a million years".to_string()
            } else {
                format!("about {v:.0} {name}")
            };
        }
    }
    format!("about {secs:.0} seconds")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_is_very_weak() {
        let r = analyze("password");
        assert_eq!(r.rating, Rating::VeryWeak);
        assert!(!r.warnings.is_empty());
        assert!(matches!(
            analyze("Password1").rating,
            Rating::VeryWeak | Rating::Weak
        ));
    }

    #[test]
    fn long_random_is_strong() {
        let r = analyze("t7#Qm!z9Lp2@vXk4Rw");
        assert!(
            matches!(r.rating, Rating::Strong | Rating::VeryStrong),
            "{:?}",
            r
        );
    }

    #[test]
    fn length_beats_complexity() {
        let a = analyze("Tr0ub4d&3");
        let b = analyze("correct horse battery staple");
        assert!(b.entropy_bits > a.entropy_bits);
    }

    #[test]
    fn detects_patterns() {
        assert!(has_sequence("xx1234yy", 4));
        assert!(has_sequence("QWERTY", 4));
        assert!(has_sequence("dcba", 4));
        assert!(!has_sequence("a1c3e5", 4));
        assert!(has_repeats("abcaaa", 3));
        assert!(!has_repeats("abab", 3));
    }

    #[test]
    fn empty_password() {
        let r = analyze("");
        assert_eq!(r.entropy_bits, 0.0);
        assert_eq!(r.rating, Rating::VeryWeak);
    }

    #[test]
    fn crack_time_scales() {
        assert_eq!(crack_time(10.0), "instantly");
        assert!(crack_time(60.0).contains("years") || crack_time(60.0).contains("days"));
        assert_eq!(crack_time(120.0), "over a million years");
    }
}
