mod task_availability_regressions {
    use super::*;

    const MODEL: &str = "test.mesh-copy@fixture-r1";

    struct ActiveSibling;

    impl ObservationSource for ActiveSibling {
        fn active_model(&self, model: &ModelRecord) -> Option<(String, String)> {
            (model.support_ref == MODEL).then(|| ("test.cpu@fixture-r1".into(), "sibling".into()))
        }

        fn facts(&self, scope: &InspectionScope) -> ObservationFacts {
            let mut facts = ObservationFacts::phase_two(scope);
            if matches!(scope, InspectionScope::Selection(selection) if selection.variant == "sibling")
            {
                facts.installation_status = "installed".into();
                facts.readiness_status = "ready".into();
                facts.freshness = "fresh".into();
                facts.loaded_status = "loaded".into();
                facts.allocation_ids.push("cuda:0".into());
                facts.blockers.clear();
                facts.blockers.push(observations::reason(
                    "insufficient_memory",
                    "hardware",
                    "free_device_memory",
                ));
            }
            facts
        }
    }

    #[test]
    fn task_inventory_exposes_the_active_nondefault_readiness_and_blocker() {
        let mut package = fixture_package();
        mutate_document(&mut package, "support", MODEL, |doc| {
            let mut sibling = doc["variants"][0].clone();
            sibling["id"] = "sibling".into();
            doc["variants"].as_array_mut().unwrap().push(sibling);
        });
        let catalog = Catalog::from_packages(vec![package], DiscoveryLimits::default()).unwrap();
        let InventoryResult::Tasks(page) = catalog
            .list_observed(
                "eng_0123456789abcdef0123456789abcdef",
                InventoryQuery::Tasks {
                    limit: None,
                    cursor: None,
                    support_ref: Some(MODEL.into()),
                },
                &ActiveSibling,
            )
            .unwrap()
        else {
            panic!("expected task inventory");
        };
        let [item] = page.items.as_slice() else {
            panic!("expected one task binding");
        };
        let [default, active] = item.observations.as_slice() else {
            panic!("expected default and active task observations");
        };
        assert_eq!(default.selection["variant"], "fixture");
        assert_eq!(default.readiness.status, "not_checked");
        assert_eq!(active.selection["variant"], "sibling");
        assert_eq!(active.readiness.status, "ready");
        assert_eq!(active.eligibility.blockers[0].code, "insufficient_memory");
        assert_eq!(active.loaded.as_ref().unwrap().allocation_ids, ["cuda:0"]);
    }
}
