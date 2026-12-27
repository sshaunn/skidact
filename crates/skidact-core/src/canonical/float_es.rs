//! Pure-std, zero-unsafe, zero-indexing Schubfach `f64` shortest-roundtrip ties-to-even formatter.
//!
//! Computes exact `(digits, exp10)` such that `v = digits * 10^(exp10 - digit_count(digits))`
//! with shortest decimal representation and IEEE-754 round-to-nearest ties-to-even.

/// Coarse `10^(-16 * q)` table for `q in -20..=19`, normalized to `[2^126, 2^127)` with `r`
/// such that `2^(r - 1) <= 10^(-16 * q) < 2^r` and `g = ceil(10^(-16 * q) * 2^(127 - r))`.
const COARSE_POW10: [(u128, i32); 40] = [
    (0x40c21794f96671baf3508ac1806a3321, 1064),
    (0x74a86f90123e41fea3e35c1779951035, 1010),
    (0x69137e0cae3517c639c1977637ff9889, 957),
    (0x5ea4e8a553cede412596c3226c53a70d, 904),
    (0x553f75fdcefcef46eeddc80dcc7f755c, 851),
    (0x4cc8d379eb5f8bb2d66536d0f0547795, 798),
    (0x45294b7ff19e6497c15eb5b86ccd5538, 745),
    (0x7c97061a9bc130a2d3b84d2b666fc542, 691),
    (0x70387bc69c93aab542ddf129fa3d8a0c, 638),
    (0x65145148c2cddfc9bebdc7ba81e7ee80, 585),
    (0x5b0b5095bff30bd52bbdcc3598a6b005, 532),
    (0x52015ce2d469d373af8b10364e3104d4, 479),
    (0x49dd23e4c074c66fe33799b61b58809c, 426),
    (0x4287d6e04c91994f01f167b5e3026ed9, 373),
    (0x77d9d58b62cd8a5162e7f4a779f50810, 319),
    (0x6bf3bd47c3ed7bfdee19ba2f64bdf484, 266),
    (0x613c0fa4ffe7d36a9e5fb5b8e3b592fe, 213),
    (0x5794c6828721caeb4b385895bfa08000, 160),
    (0x4ee2d6d415b85acef810000000000000, 107),
    (0x470de4df820000000000000000000000, 54),
    (0x40000000000000000000000000000000, 1),
    (0x734aca5f6226f0ada6175f343cc4d4da, -53),
    (0x67d88f56a29cca5d33ef0c76d2c0a57a, -106),
    (0x5d893e29d8bf60acaab0600c2c06aeaa, -159),
    (0x543ff513d29cf4d29f91cc6ba3d9b113, -212),
    (0x4be2b05d35848cd2ee66c3cfe4b3ea0e, -265),
    (0x445a017bfebaa9cd88ede5810c75da0b, -318),
    (0x7b219ade7832e9bea6a30bdaffa50b6b, -372),
    (0x6ee8233e325e7250563e59fb682eedf0, -425),
    (0x63e55d373e29c1647f32529774b5c7e1, -478),
    (0x59fa7049edb9d049acf690b3b2b487ac, -531),
    (0x510b93ed9c658017dc56d0072d28353f, -584),
    (0x48ffc1bbaa11e6033db18351a313eee8, -637),
    (0x41c06f549ed25e302123e5cf2cfb8f37, -690),
    (0x76729e762518a75ed27c5fab1a923215, -744),
    (0x6ab02fe6e79970eb7d8f254d48440533, -797),
    (0x6018a192b1bd0c9cfd4888aaff7da985, -850),
    (0x568e4755af721db36d1921b28002f768, -903),
    (0x4df6673141b562bba771b3fca185761a, -956),
    (0x4638ee6cdd05a492cff86045bf8e858b, -1009),
];

const MASK64: u128 = u64::MAX as u128;

fn pow10_approx(k: i32) -> (u128, i32) {
    let q = (k + 15).div_euclid(16);
    let rem = (16 * q - k) as u32;
    let idx = (q + 20) as usize;
    let (g_c, r_c) = COARSE_POW10.get(idx).copied().unwrap_or((0, 0));
    let p10 = u128::from(10u64.pow(rem));
    let p0 = (g_c & MASK64) * p10;
    let p1 = (g_c >> 64) * p10 + (p0 >> 64);
    let shift = 65u32.saturating_sub(p1.leading_zeros());
    let mut g = if shift == 0 {
        (p1 << 64) | (p0 & MASK64)
    } else {
        (p1 << (64 - shift)) | ((p0 & MASK64) >> shift)
    };
    if shift > 0 && ((p0 as u64) & ((1u64 << shift) - 1)) != 0 {
        g += 1;
    }
    (g, r_c + shift as i32)
}

fn rop_sticky(g: u128, cp: u64, shift: i32) -> u64 {
    let cp128 = u128::from(cp);
    let p0 = cp128 * (g & MASK64);
    let p1 = cp128 * (g >> 64) + (p0 >> 64);
    let s64 = (shift - 64) as u32;
    let quot = (p1 >> s64) as u64;
    let sticky_hi = (p1 & ((1u128 << s64) - 1)) != 0;
    quot | u64::from(sticky_hi)
}

fn count_digits(mut v: u64) -> i32 {
    let mut n = 0i32;
    while v > 0 {
        v /= 10;
        n += 1;
    }
    n
}

/// Computes exact shortest-roundtrip ties-to-even decimal `(digits, exp10)` for a finite
/// positive `f64`, with trailing zeros stripped and `exp10` such that
/// `v = digits * 10^(exp10 - digit_count(digits))`.
pub(super) fn schubfach_f64(v: f64) -> (u64, i32) {
    let bits = v.to_bits();
    let bq = ((bits >> 52) & 0x7FF) as i32;
    let m = bits & ((1u64 << 52) - 1);
    let (c, q, regular) = if bq != 0 {
        ((1u64 << 52) | m, bq - 1075, m != 0 || bq == 1)
    } else {
        (m, -1074, true)
    };
    let out = (c & 1) == 0;

    let k = if q == -1074 && c < 3 {
        -324
    } else {
        let bias = if regular { 0i64 } else { -536_570_224i64 };
        ((i64::from(q) * 1_292_913_986i64 + bias) >> 32) as i32
    };

    let (g, r) = pow10_approx(k);
    let cb = c << 2;
    let cbl = cb - if regular { 2 } else { 1 };
    let cbr = cb + 2;
    let shift = 127 - r - q;

    let vbl = rop_sticky(g, cbl, shift);
    let vb = rop_sticky(g, cb, shift);
    let vbr = rop_sticky(g, cbr, shift);

    let adj = u64::from(!out);
    let lower = vbl + adj;
    let upper = vbr - adj;

    let s = vb >> 2;
    let (mut digits, mut k_out) = 'pick: {
        if s >= 10 {
            let sp10 = 10 * (s / 10);
            let tp10 = sp10 + 10;
            let upin = (sp10 << 2) >= lower;
            let wpin = (tp10 << 2) <= upper;
            if upin != wpin {
                break 'pick (if upin { sp10 } else { tp10 }, k);
            }
        }
        let t = s + 1;
        let uin = (s << 2) >= lower;
        let win = (t << 2) <= upper;
        if uin != win {
            break 'pick (if uin { s } else { t }, k);
        }
        let mid = (s << 2) + 2;
        if vb < mid || (vb == mid && (s & 1) == 0) {
            (s, k)
        } else {
            (t, k)
        }
    };

    while digits != 0 && digits % 10 == 0 {
        digits /= 10;
        k_out += 1;
    }
    let exp10 = k_out + count_digits(digits);
    (digits, exp10)
}

#[cfg(test)]
mod tests {
    use super::super::format::format_es_number;

    fn fmt(v: f64) -> String {
        let mut s = String::new();
        format_es_number(v, &mut s);
        s
    }

    #[test]
    fn schubfach_boundaries_and_ties_to_even() {
        assert_eq!(fmt(-0.0), "0");
        assert_eq!(fmt(0.0), "0");
        assert_eq!(fmt(5e-324), "5e-324");
        assert_eq!(fmt(5e-323), "5e-323");
        assert_eq!(fmt(1e-322), "1e-322");
        assert_eq!(
            fmt(f64::from_bits(0x4370_0000_0000_0029)),
            "72057594037928590"
        );
        assert_eq!(
            fmt(f64::from_bits(0x437f_ffff_ffff_fffb)),
            "144115188075855790"
        );
        assert_eq!(
            fmt(f64::from_bits(0x437f_ffff_ffff_fffc)),
            "144115188075855800"
        );
        assert_eq!(fmt(f64::MIN_POSITIVE), "2.2250738585072014e-308");
        assert_eq!(fmt(1e-6), "0.000001");
        assert_eq!(
            fmt(f64::from_bits(0x3eb0_c6f7_a0b5_ed8c)),
            "9.999999999999997e-7"
        );
        assert_eq!(fmt(5e-7), "5e-7");
        assert_eq!(fmt(1e20), "100000000000000000000");
        assert_eq!(fmt(1e21), "1e+21");
        assert_eq!(fmt(f64::MAX), "1.7976931348623157e+308");
        assert_eq!(
            fmt("140737488355328.125".parse().unwrap_or(0.0)),
            "140737488355328.12"
        );
        assert_eq!(
            fmt("1507408564916634.25".parse().unwrap_or(0.0)),
            "1507408564916634.2"
        );
    }
}
