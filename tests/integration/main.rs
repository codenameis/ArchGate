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
