//! CLI helpers for `skidact-gate` (`expose` child sandbox and `approve` zero-blind-signing client).

pub mod approve;
pub mod expose;

pub fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w.first().is_some_and(|s| s == flag))
        .and_then(|w| w.get(1).cloned())
}

pub fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

pub fn parse_csv_arg(args: &[String], flag: &str) -> Vec<String> {
    arg_val(args, flag)
        .map(|s| {
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
