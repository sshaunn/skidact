const APPLE_UTI_PREFIX: &str = "application/x-apple-uti.";

const UTI_MIME_MAP: &[(&str, &str)] = &[
    ("public.utf8-plain-text", "text/plain"),
    ("public.html", "text/html"),
    ("public.rtf", "text/rtf"),
    ("public.png", "image/png"),
    ("public.jpeg", "image/jpeg"),
    ("public.tiff", "image/tiff"),
    ("public.file-url", "text/uri-list"),
];

/// Losslessly maps a macOS UTI string into a canonical MIME type.
#[must_use]
pub fn uti_to_mime(uti: &str) -> String {
    UTI_MIME_MAP
        .iter()
        .find_map(|&(u, m)| (u == uti).then(|| m.to_string()))
        .unwrap_or_else(|| format!("{APPLE_UTI_PREFIX}{uti}"))
}

/// Losslessly maps a canonical MIME type back into a macOS UTI string.
#[must_use]
pub fn mime_to_uti(mime: &str) -> String {
    if mime == "text/plain;charset=utf-8" {
        return "public.utf8-plain-text".to_string();
    }
    UTI_MIME_MAP
        .iter()
        .find_map(|&(u, m)| (m == mime).then(|| u.to_string()))
        .unwrap_or_else(|| {
            mime.strip_prefix(APPLE_UTI_PREFIX)
                .unwrap_or(mime)
                .to_string()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mime_uti_roundtrip_is_lossless() {
        for (uti, mime) in [
            ("public.utf8-plain-text", "text/plain"),
            ("public.html", "text/html"),
            ("public.rtf", "text/rtf"),
            ("public.png", "image/png"),
            ("public.jpeg", "image/jpeg"),
            ("public.tiff", "image/tiff"),
            ("public.file-url", "text/uri-list"),
            (
                "com.skidact.custom",
                "application/x-apple-uti.com.skidact.custom",
            ),
        ] {
            assert_eq!(uti_to_mime(uti), mime);
            assert_eq!(mime_to_uti(mime), uti);
        }
    }
}
