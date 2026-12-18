//! Edit the builder and saved transaction tables in transactions/{eth,tron,btc}.rs.
#[path = "transactions/broadcast.rs"]
mod broadcast;
#[path = "transactions/btc.rs"]
mod btc;
#[path = "transactions/decode.rs"]
mod decode;
#[path = "transactions/eth.rs"]
mod eth;
#[path = "transactions/signing.rs"]
mod signing;
#[path = "transactions/tron.rs"]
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
