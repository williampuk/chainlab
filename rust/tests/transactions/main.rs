//! Edit the builder and saved transaction tables in {eth,tron,btc}.rs.
mod broadcast;
mod btc;
mod decode;
mod eth;
mod signing;
mod tron;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

trait NamedCase {
    fn name(&self) -> &'static str;
    fn run(self, selected: bool) -> Result<()>;
}

fn run_cases(cases: Vec<impl NamedCase>) -> Result<()> {
    let selected = std::env::var("CHAINLAB_CASE").unwrap_or_default();
    let mut names = std::collections::HashSet::new();
    for label in cases.iter().map(NamedCase::name) {
        if label.is_empty() || !names.insert(label) {
            return Err(format!("empty or duplicate case name {label:?}").into());
        }
    }
    if !selected.is_empty() && !names.contains(selected.as_str()) {
        return Err(format!("no transaction matched CHAINLAB_CASE={selected:?}").into());
    }
    for case in cases {
        let explicit = selected == case.name();
        if selected.is_empty() || explicit {
            println!("case={}", case.name());
            case.run(explicit)?;
        }
    }
    Ok(())
}
