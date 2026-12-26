mod variant_observation_regressions {
    use super::*;

    struct Installed;

    impl ObservationSource for Installed {
        fn active_model(&self, model: &ModelRecord) -> Option<(String, String)> {
            (model.support_ref == "test.mesh-copy@fixture-r1")
                .then(|| ("test.cpu@fixture-r1".into(), "sibling".into()))
        }

        fn facts(&self, scope: &InspectionScope) -> ObservationFacts {
            let mut facts = ObservationFacts::phase_two(scope);
            if let InspectionScope::Selection(selection) = scope {
                facts.installation_status = "installed".into();
                if selection.variant == "sibling" {
                    facts.loaded_status = "loaded".into();
                    facts.allocation_ids.push("cuda:0".into());
                }
            }
            facts
        }
    }

    #[test]
    fn loaded_filter_keeps_only_the_loaded_variant_of_a_model() {
        let mut package = fixture_package();
        mutate_document(
            &mut package,
            "support",
            "test.mesh-copy@fixture-r1",
            |doc| {
                for i in 0..100 {
                    let mut unused = doc["variants"][0].clone();
                    unused["id"] = format!("unused-{i}").into();
                    doc["variants"].as_array_mut().unwrap().push(unused);
                }
                let mut sibling = doc["variants"][0].clone();
                sibling["id"] = "sibling".into();
                doc["variants"].as_array_mut().unwrap().push(sibling);
            },
        );
        let catalog = Catalog::from_packages(vec![package], DiscoveryLimits::default()).unwrap();
        let variants = |loaded| {
            let InventoryResult::Models(page) = catalog
                .list_observed(
                    "eng_0123456789abcdef0123456789abcdef",
                    InventoryQuery::Models {
                        limit: None,
                        cursor: None,
                        task_id: Some("dissect3d.test.mesh-copy".into()),
                        task_version: None,
                        loaded,
                    },
                    &Installed,
                )
                .unwrap()
            else {
                panic!("expected models")
            };
            page.items
                .iter()
                .filter(|m| m.support_ref == "test.mesh-copy@fixture-r1")
                .flat_map(|m| &m.observations)
                .map(|row| row.selection["variant"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(variants(None), ["fixture", "sibling"]);
        assert_eq!(variants(Some(true)), ["sibling"]);
        assert!(variants(Some(false)).is_empty());
    }
}
