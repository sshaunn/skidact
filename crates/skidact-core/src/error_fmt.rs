use core::fmt;

pub(crate) fn fmt_kind_detail(
    f: &mut fmt::Formatter<'_>,
    kind: &dyn fmt::Debug,
    detail: Option<&str>,
) -> fmt::Result {
    match detail {
        Some(d) => write!(f, "{kind:?}: {d}"),
        None => write!(f, "{kind:?}"),
    }
}

pub(crate) fn fmt_debug_error(
    f: &mut fmt::Formatter<'_>,
    name: &str,
    kind: &dyn fmt::Debug,
    detail: Option<&str>,
) -> fmt::Result {
    let mut ds = f.debug_struct(name);
    ds.field("kind", kind);
    if let Some(d) = detail {
        ds.field("detail", &d);
    }
    ds.finish()
}

macro_rules! impl_core_error {
    ($err:ty, $kind:ty) => {
        impl $err {
            /// Returns the coarse error category.
            #[must_use]
            pub fn kind(&self) -> $kind {
                self.kind
            }
        }

        impl core::fmt::Debug for $err {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                crate::error_fmt::fmt_debug_error(
                    f,
                    stringify!($err),
                    &self.kind,
                    self.detail.as_deref(),
                )
            }
        }

        impl core::fmt::Display for $err {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                crate::error_fmt::fmt_kind_detail(f, &self.kind, self.detail.as_deref())
            }
        }

        impl std::error::Error for $err {}
    };
    ($err:ty, $kind:ty, source) => {
        impl $err {
            /// Returns the coarse error category.
            #[must_use]
            pub fn kind(&self) -> $kind {
                self.kind
            }
        }

        impl core::fmt::Debug for $err {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                crate::error_fmt::fmt_debug_error(
                    f,
                    stringify!($err),
                    &self.kind,
                    self.detail.as_deref(),
                )
            }
        }

        impl core::fmt::Display for $err {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                crate::error_fmt::fmt_kind_detail(f, &self.kind, self.detail.as_deref())
            }
        }

        impl std::error::Error for $err {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.source
                    .as_deref()
                    .map(|e| e as &(dyn std::error::Error + 'static))
            }
        }
    };
    ($err:ty, $kind:ty, source, custom_debug) => {
        impl $err {
            /// Returns the coarse error category.
            #[must_use]
            pub fn kind(&self) -> $kind {
                self.kind
            }
        }

        impl core::fmt::Display for $err {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                crate::error_fmt::fmt_kind_detail(f, &self.kind, self.detail.as_deref())
            }
        }

        impl std::error::Error for $err {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.source
                    .as_deref()
                    .map(|e| e as &(dyn std::error::Error + 'static))
            }
        }
    };
}

pub(crate) use impl_core_error;
