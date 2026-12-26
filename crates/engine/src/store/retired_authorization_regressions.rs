use super::*;

#[test]
fn restart_retires_only_per_job_grants_without_promoting_the_client() {
    let mut db = database();
    let request = enrollment(&db, GrantPolicy::ExecutionV1);
    let original = enroll(&mut db, request).unwrap();
    db.execute(
        "INSERT INTO client_authorizations(authorization_id, client_id, grant_policy, created_at_ms)
         VALUES('jg_11111111111111111111111111111111',?1,'job-access-v1:{}',1)",
        [original.client_id.as_str()],
    )
    .unwrap();
    for _ in 0..2 {
        initialize_schema(&mut db).unwrap();
        let active = authenticate(
            &mut db,
            original.client_id.clone(),
            TokenDigest::new([1; 32]),
        )
        .unwrap();
        assert_eq!(active.granted_operations, original.granted_operations);
        let remaining: i64 = db
            .query_row("SELECT count(*) FROM client_authorizations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(remaining, 1);
    }
}
