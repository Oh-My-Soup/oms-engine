//! Skills, commands, rules and prompts of a legacy plugin.

use std::collections::BTreeSet;

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{ConfinedRoot, EntryKind};

use super::{
    confined_files::{
        dir_exists_in_confined, file_exists_in_confined, join_rel, list_confined_sorted,
        read_confined_utf8,
    },
    identifiers::{sanitize_asset_slug, strip_allowed_extension},
    plugin_manifest::NormalizedLegacyManifest,
    plugin_root::substitute_plugin_root_in_text,
    quarantine::QuarantinedAssetFile,
};
use crate::{error::StoreError, tuf::validate_relative_path_with_kernel};

pub(super) fn load_quarantined_skills(
    confined: &ConfinedRoot,
    subroot: &str,
    meta: &NormalizedLegacyManifest,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<Vec<QuarantinedAssetFile>, StoreError> {
    let mut skills = Vec::new();
    let mut seen_names = BTreeSet::new();

    // Claude Code >= 2.1.142 parity: if `skills` is undeclared and no `skills/` directory exists,
    // check for a root `SKILL.md`.
    let default_skills_dir = join_rel(subroot, "skills");
    let root_skill_md = join_rel(subroot, "SKILL.md");
    if !meta.skills_declared
        && !dir_exists_in_confined(confined, &default_skills_dir)?
        && file_exists_in_confined(confined, &root_skill_md)?
    {
        let raw_text = read_confined_utf8(confined, &root_skill_md, plugin_label)?;
        let sanitized =
            substitute_plugin_root_in_text(&raw_text, plugin_label, referenced_helpers)?;
        let skill_slug = sanitize_asset_slug(&meta.name)?;
        let quarantined_rel = format!("assets/skills/{skill_slug}/SKILL.md");
        validate_relative_path_with_kernel(&quarantined_rel, &[])?;
        let sha = ContentDigest::sha256_of(sanitized.as_bytes());
        skills.push(QuarantinedAssetFile {
            name: skill_slug,
            original_rel_path: "SKILL.md".to_owned(),
            quarantined_rel_path: quarantined_rel,
            content: sanitized,
            content_sha256: sha,
        });
        return Ok(skills);
    }

    for skill_dir_rel in &meta.skill_dirs {
        let full_dir = join_rel(subroot, skill_dir_rel);
        if file_exists_in_confined(confined, &full_dir)? && full_dir.ends_with("SKILL.md") {
            let skill_slug = skill_dir_rel
                .trim_end_matches("/SKILL.md")
                .rsplit('/')
                .next()
                .unwrap_or(&meta.name);
            let clean_slug = sanitize_asset_slug(skill_slug)?;
            if seen_names.insert(clean_slug.clone()) {
                let raw_text = read_confined_utf8(confined, &full_dir, plugin_label)?;
                let sanitized =
                    substitute_plugin_root_in_text(&raw_text, plugin_label, referenced_helpers)?;
                let quarantined_rel = format!("assets/skills/{clean_slug}/SKILL.md");
                validate_relative_path_with_kernel(&quarantined_rel, &[])?;
                let sha = ContentDigest::sha256_of(sanitized.as_bytes());
                skills.push(QuarantinedAssetFile {
                    name: clean_slug,
                    original_rel_path: skill_dir_rel.clone(),
                    quarantined_rel_path: quarantined_rel,
                    content: sanitized,
                    content_sha256: sha,
                });
            }
            continue;
        }

        if !dir_exists_in_confined(confined, &full_dir)? {
            continue;
        }

        let listing = list_confined_sorted(confined, &full_dir, plugin_label)?;
        for entry in listing {
            match entry.kind {
                EntryKind::Directory => {
                    let candidate_md = join_rel(&full_dir, &format!("{}/SKILL.md", entry.name));
                    if file_exists_in_confined(confined, &candidate_md)? {
                        let clean_slug = sanitize_asset_slug(&entry.name)?;
                        if seen_names.insert(clean_slug.clone()) {
                            let raw_text =
                                read_confined_utf8(confined, &candidate_md, plugin_label)?;
                            let sanitized = substitute_plugin_root_in_text(
                                &raw_text,
                                plugin_label,
                                referenced_helpers,
                            )?;
                            let quarantined_rel = format!("assets/skills/{clean_slug}/SKILL.md");
                            validate_relative_path_with_kernel(&quarantined_rel, &[])?;
                            let sha = ContentDigest::sha256_of(sanitized.as_bytes());
                            skills.push(QuarantinedAssetFile {
                                name: clean_slug,
                                original_rel_path: format!(
                                    "{}/{}/SKILL.md",
                                    skill_dir_rel, entry.name
                                ),
                                quarantined_rel_path: quarantined_rel,
                                content: sanitized,
                                content_sha256: sha,
                            });
                        }
                    }
                }
                #[expect(
                    clippy::case_sensitive_file_extension_comparisons,
                    reason = "only the exact lowercase `.md` suffix marks a skill file; other spellings stay ignored"
                )]
                EntryKind::File if entry.name.ends_with(".md") => {
                    let stem = entry.name.trim_end_matches(".md");
                    let clean_slug = sanitize_asset_slug(if stem.eq_ignore_ascii_case("skill") {
                        &meta.name
                    } else {
                        stem
                    })?;
                    if seen_names.insert(clean_slug.clone()) {
                        let file_rel = join_rel(&full_dir, &entry.name);
                        let raw_text = read_confined_utf8(confined, &file_rel, plugin_label)?;
                        let sanitized = substitute_plugin_root_in_text(
                            &raw_text,
                            plugin_label,
                            referenced_helpers,
                        )?;
                        let quarantined_rel = format!("assets/skills/{clean_slug}/SKILL.md");
                        validate_relative_path_with_kernel(&quarantined_rel, &[])?;
                        let sha = ContentDigest::sha256_of(sanitized.as_bytes());
                        skills.push(QuarantinedAssetFile {
                            name: clean_slug,
                            original_rel_path: format!("{skill_dir_rel}/{}", entry.name),
                            quarantined_rel_path: quarantined_rel,
                            content: sanitized,
                            content_sha256: sha,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    skills.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(skills)
}

pub(super) fn load_quarantined_markdown_dir_group(
    confined: &ConfinedRoot,
    subroot: &str,
    configured_dirs: &[String],
    category: &str,
    allowed_exts: &[&str],
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<Vec<QuarantinedAssetFile>, StoreError> {
    let mut assets = Vec::new();
    let mut seen_names = BTreeSet::new();

    for dir_or_file in configured_dirs {
        let full_target = join_rel(subroot, dir_or_file);
        if file_exists_in_confined(confined, &full_target)? {
            if let Some(stem) = strip_allowed_extension(&full_target, allowed_exts) {
                let base_name = stem.rsplit('/').next().unwrap_or(stem);
                let clean_slug = sanitize_asset_slug(base_name)?;
                if seen_names.insert(clean_slug.clone()) {
                    let raw_text = read_confined_utf8(confined, &full_target, plugin_label)?;
                    let sanitized = substitute_plugin_root_in_text(
                        &raw_text,
                        plugin_label,
                        referenced_helpers,
                    )?;
                    let quarantined_rel = format!("assets/{category}/{clean_slug}.md");
                    validate_relative_path_with_kernel(&quarantined_rel, &[])?;
                    let sha = ContentDigest::sha256_of(sanitized.as_bytes());
                    assets.push(QuarantinedAssetFile {
                        name: clean_slug,
                        original_rel_path: dir_or_file.clone(),
                        quarantined_rel_path: quarantined_rel,
                        content: sanitized,
                        content_sha256: sha,
                    });
                }
            }
            continue;
        }

        if !dir_exists_in_confined(confined, &full_target)? {
            continue;
        }

        let listing = list_confined_sorted(confined, &full_target, plugin_label)?;
        for entry in listing {
            if entry.kind != EntryKind::File {
                continue;
            }
            let Some(stem) = strip_allowed_extension(&entry.name, allowed_exts) else {
                continue;
            };
            let clean_slug = sanitize_asset_slug(stem)?;
            if !seen_names.insert(clean_slug.clone()) {
                continue;
            }
            let file_rel = join_rel(&full_target, &entry.name);
            let raw_text = read_confined_utf8(confined, &file_rel, plugin_label)?;
            let sanitized =
                substitute_plugin_root_in_text(&raw_text, plugin_label, referenced_helpers)?;
            let quarantined_rel = format!("assets/{category}/{clean_slug}.md");
            validate_relative_path_with_kernel(&quarantined_rel, &[])?;
            let sha = ContentDigest::sha256_of(sanitized.as_bytes());
            assets.push(QuarantinedAssetFile {
                name: clean_slug,
                original_rel_path: format!("{dir_or_file}/{}", entry.name),
                quarantined_rel_path: quarantined_rel,
                content: sanitized,
                content_sha256: sha,
            });
        }
    }

    assets.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(assets)
}
