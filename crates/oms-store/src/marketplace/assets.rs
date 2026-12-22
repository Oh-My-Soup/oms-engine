//! Skills, commands, rules and prompts of a legacy plugin.

use std::collections::{BTreeMap, BTreeSet};

use oms_contracts::ContentDigest;
use oms_platform_fs_safe::{ConfinedRoot, EntryKind};

use super::{
    confined_files::{
        ContentBudget, dir_exists_in_confined, file_exists_in_confined, join_rel,
        list_confined_sorted, read_confined_utf8,
    },
    identifiers::{sanitize_asset_slug, strip_allowed_extension},
    plugin_manifest::NormalizedLegacyManifest,
    plugin_root::substitute_plugin_root_in_text,
    quarantine::QuarantinedAssetFile,
};
use crate::{error::StoreError, tuf::validate_relative_path_with_kernel};

/// Assets of one kind by name. The first file with a name wins.
type AssetsByName = BTreeMap<String, QuarantinedAssetFile>;

/// Reads the text assets of one plugin.
pub(super) struct AssetLoader<'a> {
    confined: &'a ConfinedRoot,
    subroot: &'a str,
    plugin_label: &'a str,
    /// Files of the plugin that a text or an MCP server refers to.
    pub(super) referenced_helpers: BTreeSet<String>,
    pub(super) budget: ContentBudget,
}

impl<'a> AssetLoader<'a> {
    pub(super) fn new(confined: &'a ConfinedRoot, subroot: &'a str, plugin_label: &'a str) -> Self {
        Self {
            confined,
            subroot,
            plugin_label,
            referenced_helpers: BTreeSet::new(),
            budget: ContentBudget::new(),
        }
    }

    pub(super) fn load_skills(
        &mut self,
        meta: &NormalizedLegacyManifest,
    ) -> Result<Vec<QuarantinedAssetFile>, StoreError> {
        let mut skills = AssetsByName::new();

        // Claude Code >= 2.1.142 parity: if `skills` is undeclared and no `skills/` directory
        // exists, check for a root `SKILL.md`.
        let default_skills_dir = join_rel(self.subroot, "skills");
        let root_skill_md = join_rel(self.subroot, "SKILL.md");
        if !meta.skills_declared
            && !dir_exists_in_confined(self.confined, &default_skills_dir)?
            && file_exists_in_confined(self.confined, &root_skill_md)?
        {
            self.add_skill(
                &mut skills,
                &meta.name,
                &root_skill_md,
                "SKILL.md".to_owned(),
            )?;
            return Ok(skills.into_values().collect());
        }

        for skill_dir_rel in &meta.skill_dirs {
            let full_dir = join_rel(self.subroot, skill_dir_rel);
            if file_exists_in_confined(self.confined, &full_dir)? && full_dir.ends_with("SKILL.md")
            {
                let name = skill_dir_rel
                    .trim_end_matches("/SKILL.md")
                    .rsplit('/')
                    .next()
                    .unwrap_or(&meta.name);
                self.add_skill(&mut skills, name, &full_dir, skill_dir_rel.clone())?;
                continue;
            }

            if !dir_exists_in_confined(self.confined, &full_dir)? {
                continue;
            }

            for entry in list_confined_sorted(self.confined, &full_dir, self.plugin_label)? {
                match entry.kind {
                    EntryKind::Directory => {
                        let skill_md = format!("{}/SKILL.md", entry.name);
                        let file_rel = join_rel(&full_dir, &skill_md);
                        if file_exists_in_confined(self.confined, &file_rel)? {
                            let original = format!("{skill_dir_rel}/{skill_md}");
                            self.add_skill(&mut skills, &entry.name, &file_rel, original)?;
                        }
                    }
                    #[expect(
                        clippy::case_sensitive_file_extension_comparisons,
                        reason = "only the exact lowercase `.md` suffix marks a skill file; other spellings stay ignored"
                    )]
                    EntryKind::File if entry.name.ends_with(".md") => {
                        let stem = entry.name.trim_end_matches(".md");
                        let name = if stem.eq_ignore_ascii_case("skill") {
                            &meta.name
                        } else {
                            stem
                        };
                        let file_rel = join_rel(&full_dir, &entry.name);
                        let original = format!("{skill_dir_rel}/{}", entry.name);
                        self.add_skill(&mut skills, name, &file_rel, original)?;
                    }
                    _ => {}
                }
            }
        }

        Ok(skills.into_values().collect())
    }

    /// Load the files with one of `allowed_exts` from `configured_dirs`, which may also name
    /// single files.
    pub(super) fn load_markdown_group(
        &mut self,
        configured_dirs: &[String],
        category: &str,
        allowed_exts: &[&str],
    ) -> Result<Vec<QuarantinedAssetFile>, StoreError> {
        let mut assets = AssetsByName::new();

        for dir_or_file in configured_dirs {
            let full_target = join_rel(self.subroot, dir_or_file);
            if file_exists_in_confined(self.confined, &full_target)? {
                if let Some(stem) = strip_allowed_extension(&full_target, allowed_exts) {
                    let slug = sanitize_asset_slug(stem.rsplit('/').next().unwrap_or(stem))?;
                    let destination = format!("assets/{category}/{slug}.md");
                    self.add_asset(
                        &mut assets,
                        slug,
                        &full_target,
                        dir_or_file.clone(),
                        destination,
                    )?;
                }
                continue;
            }

            if !dir_exists_in_confined(self.confined, &full_target)? {
                continue;
            }

            for entry in list_confined_sorted(self.confined, &full_target, self.plugin_label)? {
                if entry.kind != EntryKind::File {
                    continue;
                }
                let Some(stem) = strip_allowed_extension(&entry.name, allowed_exts) else {
                    continue;
                };
                let slug = sanitize_asset_slug(stem)?;
                let destination = format!("assets/{category}/{slug}.md");
                self.add_asset(
                    &mut assets,
                    slug,
                    &join_rel(&full_target, &entry.name),
                    format!("{dir_or_file}/{}", entry.name),
                    destination,
                )?;
            }
        }

        Ok(assets.into_values().collect())
    }

    fn add_skill(
        &mut self,
        skills: &mut AssetsByName,
        name: &str,
        file_rel: &str,
        original_rel_path: String,
    ) -> Result<(), StoreError> {
        let slug = sanitize_asset_slug(name)?;
        let destination = format!("assets/skills/{slug}/SKILL.md");
        self.add_asset(skills, slug, file_rel, original_rel_path, destination)
    }

    fn add_asset(
        &mut self,
        assets: &mut AssetsByName,
        name: String,
        file_rel: &str,
        original_rel_path: String,
        quarantined_rel_path: String,
    ) -> Result<(), StoreError> {
        if assets.contains_key(&name) {
            return Ok(());
        }
        let raw_text = read_confined_utf8(self.confined, file_rel, self.plugin_label)?;
        self.budget.charge(raw_text.len(), self.plugin_label)?;
        let content = substitute_plugin_root_in_text(
            &raw_text,
            self.plugin_label,
            &mut self.referenced_helpers,
        )?;
        validate_relative_path_with_kernel(&quarantined_rel_path, &[])?;
        let content_sha256 = ContentDigest::sha256_of(content.as_bytes());
        assets.insert(
            name.clone(),
            QuarantinedAssetFile {
                name,
                original_rel_path,
                quarantined_rel_path,
                content,
                content_sha256,
            },
        );
        Ok(())
    }
}
