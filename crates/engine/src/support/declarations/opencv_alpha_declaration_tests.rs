use super::*;

#[test]
fn opencv_alpha_declaration_accepts_only_the_pinned_constraint_revision() {
    let inputs: Value = serde_json::json!({"properties":{"image":{"type":"array"}}}).into();
    let parameters: Value = serde_json::json!({"properties":{"prep":{"type":"string"}}}).into();
    let outputs = Value::Null;
    for (kind, id, revision, expected) in [
        ("alpha_valid", "dissect3d.part_set.validator", "1", true),
        ("alpha_valid", "dissect3d.png-alpha.opencv-4-11", "1", true),
        ("alpha_valid", "dissect3d.png-alpha.opencv-4-11", "2", false),
        ("alignment", "dissect3d.png-alpha.opencv-4-11", "1", false),
    ] {
        let constraint: Value = serde_json::json!([{
            "kind":kind, "fields":["inputs.image","parameters.prep"],
            "validator":{"id":id,"revision":revision}, "description":"Check alpha"
        }])
        .into();
        let mut unresolved = Vec::new();
        validate_constraints(
            &constraint,
            &inputs,
            &parameters,
            &outputs,
            ConstraintValidators {
                legacy: false,
                part_set: true,
            },
            &mut unresolved,
            "constraints",
        )
        .unwrap();
        assert_eq!(unresolved.is_empty(), expected, "{kind} {id}@{revision}");
    }
}
