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
