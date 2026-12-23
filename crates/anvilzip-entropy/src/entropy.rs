/// Computes Shannon entropy in bits per byte over `data`, returning a value in `0.0..=8.0`.
///
/// Returns `0.0` for empty input.
#[must_use]
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }

    let mut counts = [0usize; 256];
    for &byte in data {
        counts[usize::from(byte)] += 1;
    }

    let total = usize_to_f64(data.len());
    // Rewrite -sum((c / N) * log2(c / N)) as log2(N) - (1 / N) * sum(c * log2(c))
    // so only a single division runs after the histogram pass.
    let mut sum_c_log_c = 0.0_f64;
    for count in counts {
        if count > 0 {
            let c = usize_to_f64(count);
            sum_c_log_c += c * c.log2();
        }
    }

    let entropy = total.log2() - (sum_c_log_c / total);
    entropy.clamp(0.0, 8.0)
}

#[allow(clippy::cast_precision_loss)]
const fn usize_to_f64(n: usize) -> f64 {
    n as f64
}

#[cfg(test)]
mod tests {
    use super::shannon_entropy;

    #[test]
    fn empty_and_constant_slices_have_zero_entropy() {
        assert!((shannon_entropy(&[]) - 0.0).abs() < f64::EPSILON);
        assert!((shannon_entropy(&[0x41; 16_384]) - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn two_equally_likely_symbols_yield_one_bit() {
        let mut buf = Vec::with_capacity(4096);
        for i in 0..4096 {
            buf.push(if i % 2 == 0 { 0x00 } else { 0xFF });
        }
        let h = shannon_entropy(&buf);
        assert!((h - 1.0).abs() < 1e-12, "expected 1.0, got {h}");
    }

    #[test]
    fn uniform_byte_distribution_yields_eight_bits() {
        let mut buf = Vec::with_capacity(16_384);
        for _ in 0..64 {
            for b in 0u8..=255 {
                buf.push(b);
            }
        }
        let h = shannon_entropy(&buf);
        assert!((h - 8.0).abs() < 1e-12, "expected 8.0, got {h}");
    }

    #[test]
    fn english_source_code_has_moderate_entropy() {
        let sample = br"
            pub fn classify(input: &[u8]) -> bool {
                let mut counts = [0u32; 256];
                for &b in input { counts[usize::from(b)] += 1; }
                counts[0] < input.len() as u32
            }
        "
        .repeat(64);
        let h = shannon_entropy(&sample);
        assert!(h > 3.5 && h < 6.0, "unexpected text entropy: {h}");
    }
}
