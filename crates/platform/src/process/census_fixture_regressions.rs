use super::run_census_fixture;

#[test]
fn census_fixture_ignores_site_executable_rewrite() {
    run_census_fixture(Some("import sys\nsys.executable += '.site-rewritten'\n"));
}
