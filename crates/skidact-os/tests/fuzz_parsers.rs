#![cfg(feature = "ax")]

use std::time::Instant;

use skidact_os::ax::sanitize_text;

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }
}

fn is_forbidden_control_or_bidi(ch: char) -> bool {
    let code = ch as u32;
    (code < 0x20 && ch != '\n' && ch != '\t')
        || code == 0x7F
        || (0x0080..=0x009F).contains(&code)
        || (0x202A..=0x202E).contains(&code)
        || (0x2066..=0x2069).contains(&code)
        || matches!(code, 0x200E | 0x200F | 0x061C)
}

#[test]
fn fuzz_sanitize_text_invariants() {
    let t0 = Instant::now();
    let mut rng = XorShift64(0x5EED_DEAD_0003_0003);

    let roles = [
        "AXStaticText",
        "AXTextField",
        "AXSecureTextField",
        "AXPasswordField",
        "AXButton",
    ];
    let fragments = [
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN \u{202E}PRIVATE\x00 KEY-----",
        "-----BEGIN RSA\x7F PRIVATE\u{0085} KEY-----",
        "-----BEGIN OPENSSH\u{2066} PRIVATE KEY-----",
        "Bearer sk-secret123456",
        "bearer\t\tghp_abcDEF123456",
        "token=AKIAIOSFODNN7EXAMPLE",
        "sk-proj-abc123XYZ",
        "ghp_0123456789abcdef",
        "normal text 中文 🚀",
        "\x00\x07\x1B\x7F\u{009F}\u{202E}\u{2069}\u{200E}\u{061C}",
    ];

    let mut raw = String::with_capacity(512);
    for i in 0..12_000usize {
        raw.clear();
        let frag_count = 1 + rng.next_usize(4);
        for _ in 0..frag_count {
            if rng.next_usize(3) == 0 {
                let frag = fragments
                    .get(rng.next_usize(fragments.len()))
                    .copied()
                    .unwrap_or("");
                raw.push_str(frag);
            } else {
                let n_chars = rng.next_usize(40);
                for _ in 0..n_chars {
                    let cp = match rng.next_usize(6) {
                        0 => (rng.next_u64() % 0x20) as u32,
                        1 => 0x7F,
                        2 => 0x0080 + (rng.next_u64() % 0x20) as u32,
                        3 => 0x202A + (rng.next_u64() % 5) as u32,
                        4 => 0x4E00 + (rng.next_u64() % 128) as u32,
                        _ => 0x20 + (rng.next_u64() % 95) as u32,
                    };
                    if let Some(ch) = char::from_u32(cp) {
                        raw.push(ch);
                    }
                }
            }
            raw.push(' ');
        }

        let role = roles
            .get(i % roles.len())
            .copied()
            .unwrap_or("AXStaticText");
        let max_bytes = rng.next_usize(1025);
        let out = sanitize_text(role, &raw, max_bytes);

        if out != "[REDACTED]" {
            assert!(
                out.len() <= max_bytes,
                "output len {} exceeded max_bytes {max_bytes}",
                out.len()
            );
        }
        assert!(std::str::from_utf8(out.as_bytes()).is_ok());
        assert!(
            !out.chars().any(is_forbidden_control_or_bidi),
            "forbidden control/BiDi char survived in output"
        );
        let lower_out = out.to_ascii_lowercase();
        assert!(
            !lower_out.contains("begin private key")
                && !lower_out.contains("begin rsa private key")
                && !lower_out.contains("begin openssh private key"),
            "PEM private key header leaked in output: {out}"
        );
    }

    assert!(
        t0.elapsed().as_secs() < 5,
        "sanitize_text fuzz exceeded budget"
    );
}
