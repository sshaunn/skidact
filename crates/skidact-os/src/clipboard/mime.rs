const APPLE_UTI_PREFIX: &str = "application/x-apple-uti.";

/// Losslessly maps a macOS UTI string into a canonical MIME type.
#[must_use]
pub fn uti_to_mime(uti: &str) -> String {
    match uti {
        "public.utf8-plain-text" => "text/plain".to_string(),
        "public.html" => "text/html".to_string(),
        "public.rtf" => "text/rtf".to_string(),
        "public.png" => "image/png".to_string(),
        "public.jpeg" => "image/jpeg".to_string(),
        "public.tiff" => "image/tiff".to_string(),
        "public.file-url" => "text/uri-list".to_string(),
        other => format!("{APPLE_UTI_PREFIX}{other}"),
    }
}

/// Losslessly maps a canonical MIME type back into a macOS UTI string.
#[must_use]
pub fn mime_to_uti(mime: &str) -> String {
    match mime {
        "text/plain" | "text/plain;charset=utf-8" => "public.utf8-plain-text".to_string(),
        "text/html" => "public.html".to_string(),
        "text/rtf" => "public.rtf".to_string(),
        "image/png" => "public.png".to_string(),
        "image/jpeg" => "public.jpeg".to_string(),
        "image/tiff" => "public.tiff".to_string(),
        "text/uri-list" => "public.file-url".to_string(),
        other => other
            .strip_prefix(APPLE_UTI_PREFIX)
            .unwrap_or(other)
            .to_string(),
    }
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
