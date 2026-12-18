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

#[test]
fn transactions() -> Result<()> {
    run_cases(eth::cases(), tron::cases(), btc::cases())
}

#[test]
fn raw_transactions() -> Result<()> {
    run_cases(eth::raw_cases(), tron::raw_cases(), btc::raw_cases())
}

enum Case {
    Eth(eth::Case),
    Tron(tron::Case),
    Btc(btc::Case),
}

impl Case {
    fn name(&self) -> &'static str {
        match self {
            Self::Eth(c) => c.name,
            Self::Tron(c) => c.name,
            Self::Btc(c) => c.name,
        }
    }
    fn run(self, selected: bool) -> Result<()> {
        match self {
            Self::Eth(c) => c.run(selected),
            Self::Tron(c) => c.run(selected),
            Self::Btc(c) => c.run(selected),
        }
    }
}

fn run_cases(eth: Vec<eth::Case>, tron: Vec<tron::Case>, btc: Vec<btc::Case>) -> Result<()> {
    let cases: Vec<_> = eth
        .into_iter()
        .map(Case::Eth)
        .chain(tron.into_iter().map(Case::Tron))
        .chain(btc.into_iter().map(Case::Btc))
        .collect();
    let selected = std::env::var("CHAINLAB_CASE").unwrap_or_default();
    let mut names = std::collections::HashSet::new();
    for label in cases.iter().map(Case::name) {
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
