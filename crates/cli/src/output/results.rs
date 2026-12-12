//! Human presentation of committed result manifests.

use super::{CommandOutcome, escape_terminal_field};

/// Build the outcome from the verified manifest bytes and, in human mode,
/// render a part-set summary when the result has one.
pub(crate) fn result_show(
    result: crate::commands::results::ShowResult,
    json: bool,
) -> CommandOutcome {
    let outcome = CommandOutcome::success_raw("results show", result.raw);
    if json {
        outcome
    } else {
        outcome.with_human_summary(result.part_set.as_deref().map(part_set_summary))
    }
}

fn part_set_summary(manifest: &dissect3d_api::PartSetManifest) -> String {
    use std::collections::BTreeMap;
    use std::fmt::Write;
    let esc = escape_terminal_field;
    let mut summary = format!(
        "Result {}\nJob {}\n",
        esc(&manifest.result_id),
        manifest.job_id.as_str(),
    );
    let mut artifact_names = BTreeMap::new();
    for file in &manifest.files {
        artifact_names.insert(file.artifact_id.as_str(), esc(&file.filename));
        let _ = writeln!(
            summary,
            "Artifact {} (format={}, role={}, availability={})",
            esc(&file.filename),
            esc(&file.format),
            esc(&file.role),
            esc(&file.availability),
        );
    }
    let filenames_for = |ids: &[String]| {
        ids.iter()
            .filter_map(|id| artifact_names.get(id.as_str()).map(String::as_str))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let coordinates = &manifest.coordinates;
    let _ = writeln!(
        summary,
        "Coordinates: axes={}, handedness={}, units={}, scale={}",
        esc(&coordinates.axes),
        esc(&coordinates.handedness),
        esc(&coordinates.units),
        esc(&coordinates.scale_assumption),
    );
    if let Some(space) = &coordinates.space {
        let _ = writeln!(summary, "Coordinate space: {}", esc(space));
    }
    let assembly = &manifest.assembly;
    let _ = writeln!(
        summary,
        "Assembly convention: {}, {} vectors, {}",
        esc(&assembly.matrix_storage),
        esc(&assembly.vectors),
        esc(&assembly.composition),
    );
    // An explicit null is reported as a value. An omitted transform has no line.
    for (label, transform) in [
        ("Normalization transform", &assembly.normalization_transform),
        (
            "Inverse normalization transform",
            &assembly.inverse_normalization_transform,
        ),
    ] {
        if let Some(transform) = transform
            && let Ok(value) = serde_json::to_string(transform)
        {
            let _ = writeln!(summary, "{label}: {value}");
        }
    }
    for part in &manifest.components {
        let _ = write!(
            summary,
            "Part {} {} ({})",
            part.part_index,
            esc(&part.component_id),
            esc(&part.status),
        );
        if let Some(parent) = &part.parent_id {
            let _ = write!(summary, " parent={}", esc(parent));
        }
        if let Some(reason) = &part.failure_reason {
            let _ = write!(summary, " reason={}", esc(reason));
        }
        if !part.artifact_ids.is_empty() {
            let _ = write!(summary, " artifacts={}", filenames_for(&part.artifact_ids));
        }
        if let Ok(transform) = serde_json::to_string(&part.local_transform) {
            let _ = write!(summary, " local_transform={transform}");
        }
        summary.push('\n');
    }
    if let Some(segmentation) = &manifest.segmentation {
        let _ = writeln!(
            summary,
            "Segmentation: {}/{} faces assigned, {} unassigned (input role {})",
            segmentation.assigned_face_count,
            segmentation.input_face_count,
            segmentation.unassigned_input_faces.len(),
            esc(&segmentation.input_role),
        );
        if let Some(Some(artifact)) = &segmentation.target_artifact_id {
            let _ = writeln!(summary, "Segmentation target: {}", esc(artifact));
        }
    }
    let materials = &manifest.materials;
    let _ = writeln!(summary, "Materials: {}", esc(&materials.status));
    if !materials.artifact_ids.is_empty() {
        let _ = writeln!(
            summary,
            "Material artifacts: {}",
            filenames_for(&materials.artifact_ids),
        );
    }
    for slot in materials.slots.iter().flatten() {
        let name = slot
            .artifact_id
            .as_deref()
            .and_then(|id| artifact_names.get(id))
            .map_or("unassigned", String::as_str);
        let _ = writeln!(summary, "Material slot {}: {name}", esc(&slot.slot));
    }
    let provenance = &manifest.provenance;
    let selection = &provenance.resolved.selection;
    let _ = writeln!(
        summary,
        "Provenance: task {}@{}, support {}, runtime {}, {} inputs",
        esc(&selection.task.id),
        esc(&selection.task.version),
        esc(&selection.support_ref),
        esc(&selection.runtime_ref),
        provenance.input_identities.len(),
    );
    if let Some(path) = &provenance.preprocessing_path {
        let _ = writeln!(summary, "Preprocessing: {}", esc(path));
    }
    if let Some(stages) = &provenance.pipeline_stages {
        let _ = writeln!(
            summary,
            "Pipeline stages: {}",
            stages
                .iter()
                .map(|stage| esc(stage))
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    for limitation in &provenance.reproducibility_limits {
        let _ = writeln!(summary, "Reproducibility limit: {}", esc(limitation));
    }
    let validation = &manifest.validation;
    let _ = write!(
        summary,
        "Reported validation: {}@{}, geometry_valid={}, part_count_valid={}, partial={}",
        esc(&validation.validator_id),
        esc(&validation.validator_revision),
        validation.geometry_valid,
        validation.part_count_valid,
        validation.partial,
    );
    if let Some(valid) = validation.segmentation_valid {
        let _ = write!(summary, ", segmentation_valid={valid}");
    }
    for component in &validation.missing_components {
        let _ = write!(summary, "\nMissing component: {}", esc(component));
    }
    for finding in &validation.findings {
        let _ = write!(
            summary,
            "\n{}: {}",
            esc(&finding.severity),
            esc(&finding.code)
        );
        if let Some(component) = &finding.component_id {
            let _ = write!(summary, " component={}", esc(component));
        }
        if let Some(index) = finding.part_index {
            let _ = write!(summary, " part_index={index}");
        }
    }
    summary
}
