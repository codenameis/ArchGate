#![cfg(test)]

mod audit_suite;
mod boundary_suite;
mod cli_e2e_suite;
mod cohesion_suite;
mod compressor_suite;
mod fixtures;
mod git_history_suite;
mod graph_rules_suite;
mod guard_suite;
mod policy_workspace;
mod scaffold_suite;
mod scip_suite;
mod vcs_suite;

#[test]
fn stub_zones_and_cli_entry_are_linked_and_callable() {
    assert_eq!(archgate::guard::zone_name(), "L2_engines");
    assert_eq!(archgate::guard::shell::zone_name(), "L2_engines");
    assert_eq!(archgate::boundary::zone_name(), "L2_engines");
    assert_eq!(archgate::compressor::zone_name(), "L2_engines");
    assert_eq!(archgate::scip::zone_name(), "L2_engines");
    assert_eq!(archgate::git_history::zone_name(), "L2_engines");
    assert_eq!(archgate::scaffold::zone_name(), "L2_engines");
    assert_eq!(archgate::cohesion::zone_name(), "L3a_analysis");
    assert_eq!(archgate::audit::zone_name(), "L3a_analysis");
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = archgate::cli::run_with_io(
        ["archgate", "--version"],
        std::io::Cursor::new(Vec::<u8>::new()),
        &mut out,
        &mut err,
    );
    assert_eq!(code, std::process::ExitCode::SUCCESS);
    assert!(String::from_utf8(out).unwrap().contains("archgate"));
    assert_eq!(String::from_utf8(err).unwrap(), "");
    let entry: fn() -> std::process::ExitCode = archgate::cli::run;
    assert!(format!("{entry:p}").starts_with("0x"));
}
