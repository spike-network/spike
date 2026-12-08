use super::{
    Request, cached_editor_request, graph_copy, group_editor_parameters,
    group_editor_primary_parameters, managed_graph, named_tunnel_copy, section_graph,
};
use anyhow::{Context, Result, anyhow, ensure};
use serde_json::{Value, json};
use spike_core::profile::{
    COMMON_GROUP_PARAMS, COMMON_PROXY_PARAMS, DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS,
    GROUP_TYPES, PROXY_TYPES, ParseOptions, ProxyDefinition, ProxyLayout, add_group_profile_entry,
    add_proxy_profile_entry, delete_group_profile_entry, delete_proxy_profile_entry,
    duplicate_group_profile_entry, duplicate_proxy_profile_entry, group_network_conditions,
    group_profile_entries, lookup_group_type, parse_group_body, parse_group_definition,
    parse_proxy_definition, parse_str, proxy_parameter_choices, proxy_profile_entries,
    rename_policy_profile_entries, replace_group_network_conditions, serialize_group_definition,
    serialize_proxy_definition, update_group_profile_entry, update_proxy_profile_entry,
};

pub(super) fn dispatch(request: Request) -> Result<Value> {
    match request {
        Request::PlanFilePolicyDelete {
            path,
            source_path,
            line,
            expected_raw_line,
        } => Ok(serde_json::to_value(
            spike_core::profile::plan_file_policy_delete(
                std::path::Path::new(&path),
                std::path::Path::new(&source_path),
                line,
                &expected_raw_line,
            )
            .map_err(|error| anyhow!(error))?,
        )?),
        Request::PlanFilePolicyRename {
            path,
            source_path,
            line,
            expected_raw_line,
            name,
        } => {
            let result = spike_core::profile::plan_file_policy_rename(
                &path,
                &source_path,
                line,
                &expected_raw_line,
                &name,
            )
            .map_err(|error| anyhow!(error))?;
            Ok(serde_json::to_value(result)?)
        }
        Request::PlanCachedFileEntryRename {
            cache_dir,
            installed_dir,
            request,
        } => cached_editor_request(move || async move {
            crate::section::preview::plan_cached_file_entry_rename(
                &cache_dir,
                installed_dir.as_deref(),
                &request,
            )
            .await
        }),
        Request::PlanCachedFilePolicyDelete {
            cache_dir,
            installed_dir,
            request,
        } => cached_editor_request(move || async move {
            crate::section::preview::plan_cached_file_policy_delete(
                &cache_dir,
                installed_dir.as_deref(),
                &request,
            )
            .await
        }),
        Request::PlanFileKeystoreRename {
            path,
            source_path,
            line,
            expected_raw_line,
            name,
        } => {
            let result = spike_core::profile::plan_file_keystore_rename(
                &path,
                &source_path,
                line,
                &expected_raw_line,
                &name,
            )
            .map_err(|error| anyhow!(error))?;
            Ok(serde_json::to_value(result)?)
        }
        Request::PlanProfileTrash {
            directory,
            path,
            protected_paths,
        } => Ok(serde_json::to_value(
            crate::file::management::plan_profile_trash(&directory, &path, &protected_paths)?,
        )?),
        Request::ValidateProfileTrashPlan {
            plan,
            protected_paths,
        } => {
            crate::file::management::validate_profile_trash_plan(&plan, &protected_paths)?;
            Ok(json!({"valid": true}))
        }
        Request::PlanProfileImport { path } => Ok(serde_json::to_value(
            spike_core::runtime::profile_import::plan_profile_import(&path)?,
        )?),
        Request::PlanProfileRename {
            directory,
            path,
            name,
            protected_paths,
        } => Ok(serde_json::to_value(
            crate::file::rename::plan_profile_rename(&directory, &path, &name, &protected_paths)?,
        )?),
        Request::ValidateProfileRenamePlan {
            plan,
            protected_paths,
        } => {
            crate::file::rename::validate_profile_rename_plan(&plan, &protected_paths)?;
            Ok(json!({"valid": true}))
        }
        Request::PlanCachedProfileRename {
            cache_dir,
            installed_dir,
            request,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::section::preview::plan_cached_profile_rename(
                    &cache_dir,
                    installed_dir.as_deref(),
                    &request,
                )
                .await?,
            )?)
        }),
        Request::ValidateCachedProfileRenamePlan {
            cache_dir,
            installed_dir,
            plan,
            protected_paths,
        } => cached_editor_request(move || async move {
            crate::section::preview::validate_cached_profile_rename_plan(
                &cache_dir,
                installed_dir.as_deref(),
                &plan,
                &protected_paths,
            )
            .await?;
            Ok(json!({"valid": true}))
        }),
        Request::ValidateCachedProfileRenameResult {
            cache_dir,
            installed_dir,
            plan,
            identities,
        } => cached_editor_request(move || async move {
            crate::section::preview::validate_cached_profile_rename_result(
                &cache_dir,
                installed_dir.as_deref(),
                &plan,
                &identities,
            )
            .await?;
            Ok(json!({"valid": true}))
        }),
        Request::InspectUnusedTailscaleIdentities {
            state_dir,
            cache_dir,
            installed_dir,
            profiles,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::tailscale::identities::inspect_unused_tailscale_identities(
                    &state_dir,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &profiles,
                )
                .await?,
            )?)
        }),
        Request::ReclaimUnusedTailscaleIdentities {
            state_dir,
            cache_dir,
            installed_dir,
            profiles,
            plan,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::tailscale::identities::reclaim_unused_tailscale_identities(
                    &state_dir,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &profiles,
                    &plan,
                )
                .await?,
            )?)
        }),
        Request::LinkRenamedTailscaleIdentities {
            state_dir,
            cache_dir,
            installed_dir,
            from,
            to,
        } => cached_editor_request(move || async move {
            let count = crate::tailscale::identities::link_renamed_tailscale_identities(
                &state_dir,
                &cache_dir,
                installed_dir.as_deref(),
                &from,
                &to,
            )
            .await?;
            Ok(json!({"count": count}))
        }),
        Request::UnlinkRenamedTailscaleIdentities {
            state_dir,
            cache_dir,
            installed_dir,
            kept,
            dropped,
        } => cached_editor_request(move || async move {
            let count = crate::tailscale::identities::unlink_renamed_tailscale_identities(
                &state_dir,
                &cache_dir,
                installed_dir.as_deref(),
                &kept,
                &dropped,
            )
            .await?;
            Ok(json!({"count": count}))
        }),
        Request::FilePolicyNames { path } => {
            let profile = spike_core::profile::parse_file(&path, &ParseOptions::default())?;
            Ok(
                json!({ "policies": profile.all_policy_names(), "policy_choices": profile.policy_editor_choices() }),
            )
        }
        Request::FileClientCertificateNames { ref path }
        | Request::FileSshPrivateKeyNames { ref path }
        | Request::FileWireguardPrivateKeyNames { ref path } => {
            let wanted = match request {
                Request::FileSshPrivateKeyNames { .. } => {
                    spike_core::profile::KeystoreKind::OpensshPrivateKey
                }
                Request::FileWireguardPrivateKeyNames { .. } => {
                    spike_core::profile::KeystoreKind::WireguardPrivateKey
                }
                _ => spike_core::profile::KeystoreKind::P12,
            };
            let profile = spike_core::profile::parse_file(path, &ParseOptions::default())?;
            let source =
                spike_core::profile::profile_section_view_source(&profile, "Keystore", None, None)
                    .map_err(|error| anyhow!(error))?;
            let entries = spike_core::profile::keystore_profile_entries(&source)
                .map_err(|error| anyhow!(error))?;
            let mut items = std::collections::BTreeMap::new();
            for entry in entries {
                let key = entry.name.to_ascii_lowercase();
                if let Some((previous, _)) = items.get(&key) {
                    ensure!(previous == &entry.name, "Keystore item name collision");
                }
                items.insert(key, (entry.name, entry.kind));
            }
            let names: Vec<_> = items
                .into_values()
                .filter_map(|(name, kind)| (kind == Some(wanted)).then_some(name))
                .collect();
            Ok(json!({ "names": names }))
        }
        Request::FileDnsScriptNames { path } => {
            let profile = spike_core::profile::parse_file(&path, &ParseOptions::default())?;
            Ok(json!({"names": spike_core::runtime::dns_script_names(&profile)}))
        }
        Request::NamedTunnelProxySources {
            profile_path,
            proxy_path,
            definition,
            installed_dir,
        } => Ok(serde_json::to_value(
            crate::named_tunnel::sources::read_named_tunnel_proxy_sources(
                &profile_path,
                &proxy_path,
                &definition,
                installed_dir.as_deref(),
            )?,
        )?),
        Request::RebindCachedNamedTunnelProxySourcesAfterRollback {
            envelope,
            restored,
            proxy_path,
            definition,
            expected_binding,
            runtime_reloaded,
        } => {
            cached_editor_request(move || async move {
                let result = if runtime_reloaded {
                    crate::section::preview::rebind_cached_named_tunnel_proxy_sources_after_runtime_rollback(
                        &envelope, &restored, &proxy_path, &definition, &expected_binding).await?
                } else {
                    crate::section::preview::rebind_cached_named_tunnel_proxy_sources_after_rollback(
                        &envelope, &restored, &proxy_path, &definition, &expected_binding).await?
                };
                Ok(serde_json::to_value(result)?)
            })
        }
        Request::CachedNamedTunnelProxySources {
            path,
            proxy_path,
            cache_dir,
            installed_dir,
            definition,
            expected_binding,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::section::preview::read_cached_named_tunnel_proxy_sources(
                    &path,
                    &proxy_path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &definition,
                    expected_binding.as_deref(),
                )
                .await?,
            )?)
        }),
        Request::PlanCachedProfileUnlink {
            path,
            cache_dir,
            installed_dir,
            section,
            expected_binding,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::unlink::transaction::plan_cached_profile_unlink(
                    &path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &section,
                    expected_binding.as_deref(),
                )
                .await?,
            )?)
        }),
        Request::PrepareCachedProfileSectionUnlink {
            path,
            cache_dir,
            installed_dir,
            section,
            expected_binding,
        } => cached_editor_request(move || async move {
            use crate::unlink::transaction as graph;
            match graph::prepare_cached_profile_section_unlink(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &section,
                expected_binding.as_deref(),
            )
            .await?
            {
                graph::CachedProfileSectionUnlinkPreparation::Inline(plan) => {
                    Ok(json!({"kind":"inline","inline":plan}))
                }
                graph::CachedProfileSectionUnlinkPreparation::Graph(plan) => {
                    Ok(json!({"kind":"graph","graph":section_graph::retain(*plan)?}))
                }
            }
        }),
        Request::PrepareCachedProfileSectionGraph {
            path,
            cache_dir,
            installed_dir,
            section,
            expected_binding,
        } => cached_editor_request(move || async move {
            section_graph::retain(
                crate::unlink::transaction::prepare_cached_profile_section_graph(
                    &path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &section,
                    expected_binding.as_deref(),
                )
                .await?,
            )
        }),
        Request::VerifyCachedProfileSectionGraph {
            id,
            published,
            restored,
            cache_handoff,
        } => {
            ensure!(
                published.is_none() || restored.is_none(),
                "Section graph phase is ambiguous"
            );
            ensure!(
                !cache_handoff || published.is_some(),
                "Cache handoff requires published identities"
            );
            let prepared = section_graph::get(id)?;
            cached_editor_request(move || async move {
                use crate::unlink::transaction as graph;
                if let Some(restored) = restored {
                    graph::verify_section_graph_restoration(&prepared, &restored).await
                } else if let Some(published) = published {
                    if cache_handoff {
                        graph::verify_section_graph_cache_handoff(&prepared, &published).await
                    } else {
                        graph::verify_section_graph_publication(&prepared, &published).await
                    }
                } else {
                    graph::verify_cached_profile_section_graph(&prepared).await?;
                    Ok(json!({"valid":true}))
                }
            })
        }
        Request::ReleaseCachedProfileSectionGraph { id } => section_graph::release(id),
        Request::PrepareCachedNamedTunnelCopyGraph {
            path,
            cache_dir,
            installed_dir,
            section,
            new_name,
            expected_binding,
        } => cached_editor_request(move || async move {
            named_tunnel_copy::retain(
                crate::unlink::transaction::prepare_cached_named_tunnel_copy_graph_sources(
                    &path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &section,
                    &new_name,
                    expected_binding.as_deref(),
                )
                .await?,
            )
        }),
        Request::PreviewCachedNamedTunnelCopyKeystore {
            id,
            draft,
            keystore,
        } => {
            let sources = named_tunnel_copy::sources(id)?;
            cached_editor_request(move || async move {
                let preview = sources.plan_node_keystore_draft(*draft, &keystore).await?;
                Ok(json!({"shared_references":preview.shared_references}))
            })
        }
        Request::PrepareCachedNamedTunnelCopySave {
            id,
            draft,
            keystore,
            acknowledge_shared_keystore,
        } => {
            let sources = named_tunnel_copy::sources(id)?;
            cached_editor_request(move || async move {
                let prepared = if let Some(keystore) = keystore {
                    sources
                        .clone()
                        .prepare_node_keystore_save(*draft, &keystore, acknowledge_shared_keystore)
                        .await?
                } else {
                    sources.clone().prepare_node_save(*draft).await?
                };
                named_tunnel_copy::freeze(id, &sources, prepared)
            })
        }
        Request::PrepareNamedTunnelProxyCopy {
            path,
            proxy_path,
            cache_dir,
            installed_dir,
            definition,
        } => cached_editor_request(move || async move {
            use crate::unlink::transaction::{
                NamedTunnelProxyCopyDraft, prepare_named_tunnel_proxy_copy,
            };
            match prepare_named_tunnel_proxy_copy(
                &path,
                &proxy_path,
                &cache_dir,
                installed_dir.as_deref(),
                definition,
            )
            .await?
            {
                NamedTunnelProxyCopyDraft::Inline(draft) => {
                    Ok(json!({"kind":"inline","draft":draft}))
                }
                NamedTunnelProxyCopyDraft::Graph(draft) => {
                    let mut result = json!({"kind":"graph","definition":draft.definition,"sources":draft.sources});
                    result["graph"] = named_tunnel_copy::retain(draft.graph)?;
                    Ok(result)
                }
            }
        }),
        Request::PrepareCopiedNamedTunnelProxyGraph {
            path,
            proxy_path,
            cache_dir,
            installed_dir,
            definition,
        } => cached_editor_request(move || async move {
            let draft = crate::unlink::transaction::prepare_copied_named_tunnel_proxy_graph(
                &path,
                &proxy_path,
                &cache_dir,
                installed_dir.as_deref(),
                definition,
            )
            .await?;
            let mut result = json!({"definition":draft.definition,"sources":draft.sources});
            result["graph"] = named_tunnel_copy::retain(draft.graph)?;
            Ok(result)
        }),
        Request::VerifyCachedNamedTunnelCopySave {
            id,
            published,
            restored,
            cache_handoff,
        } => {
            ensure!(
                published.is_none() || restored.is_none(),
                "Copied tunnel save phase is ambiguous"
            );
            let prepared = named_tunnel_copy::save(id)?;
            cached_editor_request(move || async move {
                use crate::profile_source_edit::ProfileSourceEditPhase;
                let phase = if let Some(restored) = &restored {
                    ProfileSourceEditPhase::Restored(restored)
                } else if let Some(published) = &published {
                    ProfileSourceEditPhase::Published(published)
                } else {
                    ProfileSourceEditPhase::Original
                };
                prepared.verify_loaded(phase, cache_handoff).await
            })
        }
        Request::RebindNamedTunnelCopyAfterRollback {
            id,
            proxy_path,
            definition,
            restored,
            cache_handoff,
        } => {
            let previous = named_tunnel_copy::save(id)?;
            cached_editor_request(move || async move {
                let (sources, fresh) = previous
                    .rebind_after_rollback(&restored, &proxy_path, &definition, cache_handoff)
                    .await?;
                let result = serde_json::to_value(sources)?;
                named_tunnel_copy::rebind(id, &previous, fresh)?;
                Ok(result)
            })
        }
        Request::ReleaseCachedNamedTunnelCopy { id } => named_tunnel_copy::release(id),
        Request::PrepareCachedProfileGraphCopy {
            path,
            target,
            cache_dir,
            installed_dir,
            expected_binding,
            sections,
        } => cached_editor_request(move || async move {
            graph_copy::retain(
                crate::unlink::transaction::prepare_cached_linked_graph_copy(
                    &path,
                    &target,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &sections,
                    expected_binding.as_deref(),
                )
                .await?,
            )
        }),
        Request::VerifyCachedProfileGraphCopy {
            id,
            published,
            restored,
        } => {
            ensure!(
                published.is_none() || restored.is_none(),
                "Graph copy phase is ambiguous"
            );
            let prepared = graph_copy::get(id)?;
            cached_editor_request(move || async move {
                use crate::profile_source_edit::ProfileSourceEditPhase;
                let phase = if let Some(ref restored) = restored {
                    ProfileSourceEditPhase::Restored(restored)
                } else if let Some(ref published) = published {
                    ProfileSourceEditPhase::Published(published)
                } else {
                    ProfileSourceEditPhase::Original
                };
                let binding =
                    crate::unlink::transaction::verify_cached_profile_graph_copy(&prepared, phase)
                        .await?;
                Ok(json!({"valid":true,"binding":binding}))
            })
        }
        Request::ReleaseCachedProfileGraphCopy { id } => graph_copy::release(id),
        Request::PrepareCachedManagedProfileGraph { request, target } => {
            cached_editor_request(move || async move {
                managed_graph::retain(
                    crate::unlink::transaction::prepare_cached_managed_profile_graph(
                        &request, &target,
                    )
                    .await?,
                )
            })
        }
        Request::CommitCachedManagedProfileGraph {
            id,
            published,
            checkpoint,
        } => {
            let prepared = managed_graph::get(id)?;
            cached_editor_request(move || async move {
                prepared
                    .lock()
                    .await
                    .commit(&published, checkpoint.as_deref())
                    .await
            })
        }
        #[cfg(any(unix, windows))]
        Request::SaveCachedManagedProfileGraphCheckpoint {
            id,
            path,
            published,
            creating,
            publishing,
            restoring,
        } => {
            let prepared = managed_graph::get(id)?;
            cached_editor_request(move || async move {
                prepared
                    .lock()
                    .await
                    .save_checkpoint(&path, published.as_deref(), creating, publishing, restoring)
                    .await
            })
        }
        #[cfg(any(unix, windows))]
        Request::RestoreCachedManagedProfileGraphCheckpoint { path, kind } => {
            cached_editor_request(move || async move { managed_graph::restore(&path, kind).await })
        }
        #[cfg(any(unix, windows))]
        Request::BeginCachedManagedProfileGraphCheckpointRollback {
            path,
            kind,
            restoring,
        } => cached_editor_request(move || async move {
            crate::unlink::transaction::begin_managed_graph_checkpoint_rollback(
                &path, kind, &restoring,
            )?;
            managed_graph::restore(&restoring, managed_graph::CheckpointKind::Restoring).await
        }),
        #[cfg(any(unix, windows))]
        Request::VerifyCachedManagedProfileGraphRollback { id } => {
            let prepared = managed_graph::get(id)?;
            cached_editor_request(move || async move {
                prepared.lock().await.verify_rollback_complete()
            })
        }
        Request::VerifyCachedManagedProfileGraph {
            id,
            published,
            restored,
        } => {
            ensure!(
                published.is_none() || restored.is_none(),
                "Managed graph phase is ambiguous"
            );
            let prepared = managed_graph::get(id)?;
            cached_editor_request(move || async move {
                use crate::profile_source_edit::ProfileSourceEditPhase;
                let phase = if let Some(ref restored) = restored {
                    ProfileSourceEditPhase::Restored(restored)
                } else if let Some(ref published) = published {
                    ProfileSourceEditPhase::Published(published)
                } else {
                    ProfileSourceEditPhase::Original
                };
                prepared.lock().await.verify(phase).await
            })
        }
        Request::ReleaseCachedManagedProfileGraph { id } => managed_graph::release(id),
        Request::VerifyCachedProfileUnlink {
            plan,
            published_identity,
        } => cached_editor_request(move || async move {
            crate::unlink::transaction::verify_cached_profile_unlink(&plan, published_identity)
                .await
        }),
        Request::VerifyCachedProfileUnlinkPublication {
            plan,
            published_identity,
        } => cached_editor_request(move || async move {
            crate::unlink::transaction::verify_cached_profile_unlink_publication(
                &plan,
                published_identity,
            )
            .await
        }),
        Request::ResolveEditorKeystoreDraftSelections {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
            keystore,
            since_step,
            values,
        } => cached_editor_request(move || async move {
            let sources = crate::section::preview::EditorTestSources::load(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                Some(&expected_binding),
            )
            .await?;
            Ok(
                json!({"values": sources.resolve_keystore_draft_selections(&keystore, since_step, values).await?}),
            )
        }),
        Request::ReadEditorKeystoreDraft {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
            keystore,
        } => cached_editor_request(move || async move {
            let sources = crate::section::preview::EditorTestSources::load(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                Some(&expected_binding),
            )
            .await?;
            sources.read_keystore_draft(&keystore).await
        }),
        Request::PlanEditorKeystoreDraftRename {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
            source_path,
            line,
            expected_raw_line,
            name,
            keystore,
        } => cached_editor_request(move || async move {
            if let Some(keystore) = keystore {
                let sources = crate::section::preview::EditorTestSources::load(
                    &path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    Some(&expected_binding),
                )
                .await?;
                let mut result = serde_json::to_value(
                    sources
                        .plan_keystore_draft_rename(
                            &keystore,
                            &source_path,
                            line,
                            &expected_raw_line,
                            &name,
                        )
                        .await?,
                )?;
                result["namespace_binding"] = sources.binding().into();
                ensure!(
                    serde_json::to_vec(&result)?.len() <= 60 * 1024 * 1024,
                    "Keystore draft rename result exceeds the size limit"
                );
                Ok(result)
            } else {
                crate::section::preview::plan_cached_file_entry_rename(
                    &cache_dir,
                    installed_dir.as_deref(),
                    &crate::section::preview::CachedEntryRenameRequest {
                        path,
                        source_path,
                        line,
                        expected_raw_line,
                        name,
                        keystore: true,
                        expected_binding: Some(expected_binding),
                    },
                )
                .await
            }
        }),
        Request::PreviewEditorKeystoreDraft {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
            keystore,
        } => cached_editor_request(move || async move {
            let sources = crate::section::preview::EditorTestSources::load(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                expected_binding.as_deref(),
            )
            .await?;
            sources.preview_keystore_draft(keystore.as_deref()).await
        }),
        Request::PlanEditorProxyKeystoreEdit {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
            node,
            keystore,
            acknowledge_shared_references,
        } => cached_editor_request(move || async move {
            let sources = crate::section::preview::EditorTestSources::load(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                Some(&expected_binding),
            )
            .await?;
            Ok(serde_json::to_value(
                sources
                    .plan_proxy_keystore_edit(*node, &keystore, acknowledge_shared_references)
                    .await?,
            )?)
        }),
        Request::VerifyEditorProxyKeystoreEdit {
            plan,
            published,
            restored,
            runtime_reloaded,
        } => cached_editor_request(move || async move {
            use crate::profile_source_edit::ProfileSourceEditPhase;
            ensure!(
                !(published.is_some() && restored.is_some()),
                "Publication and restoration records are mutually exclusive"
            );
            let phase = if let Some(restored) = &restored {
                ProfileSourceEditPhase::Restored(restored)
            } else if let Some(published) = &published {
                ProfileSourceEditPhase::Published(published)
            } else {
                ProfileSourceEditPhase::Original
            };
            crate::section::preview::verify_editor_proxy_keystore_edit(
                &plan,
                phase,
                runtime_reloaded,
            )
            .await
        }),
        Request::PlanCachedNamedTunnelProxyEdit {
            cache_dir,
            expected_namespace_binding,
            request,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::section::preview::plan_cached_named_tunnel_proxy_edit(
                    &cache_dir,
                    &expected_namespace_binding,
                    request,
                )
                .await?,
            )?)
        }),
        Request::PlanCachedCopiedNamedTunnelProxyEdit {
            cache_dir,
            expected_namespace_binding,
            original_name,
            request,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::section::preview::plan_cached_copied_named_tunnel_proxy_edit(
                    &cache_dir,
                    &expected_namespace_binding,
                    request,
                    &original_name,
                )
                .await?,
            )?)
        }),
        Request::VerifyCachedNamedTunnelProxyEdit {
            envelope,
            published,
        } => cached_editor_request(move || async move {
            crate::section::preview::verify_cached_named_tunnel_proxy_edit(
                &envelope,
                published.as_deref(),
            )
            .await
        }),
        Request::CachedNamedTunnelProxyContext {
            path,
            cache_dir,
            installed_dir,
            definition,
            expected_binding,
        } => cached_editor_request(move || async move {
            crate::section::preview::read_cached_named_tunnel_proxy_context(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &definition,
                expected_binding.as_deref(),
            )
            .await
        }),
        Request::VerifyCachedNamedTunnelProxyEditPublication {
            envelope,
            published,
        } => cached_editor_request(move || async move {
            crate::section::preview::verify_cached_named_tunnel_proxy_edit_publication(
                &envelope, &published,
            )
            .await
        }),
        Request::PlanBoundCopiedNamedTunnelProxyEdit {
            original_name,
            request,
        } => Ok(serde_json::to_value(
            crate::named_tunnel::sources::plan_bound_copied_named_tunnel_proxy_edit(
                request,
                &original_name,
            )?,
        )?),
        Request::PlanBoundNamedTunnelProxyEdit { request } => Ok(serde_json::to_value(
            crate::named_tunnel::sources::plan_bound_named_tunnel_proxy_edit(request)?,
        )?),
        Request::PlanNamedTunnelProxyEdit { request } => Ok(serde_json::to_value(
            crate::named_tunnel::editor::plan_named_tunnel_proxy_edit(request)?,
        )?),
        Request::VerifyNamedTunnelProxyEditSources { plan, published } => {
            crate::named_tunnel::sources::verify_named_tunnel_proxy_edit_sources(
                &plan,
                published.as_deref(),
            )?;
            Ok(json!({"valid": true}))
        }
        Request::RebindNamedTunnelProxySourcesAfterRollback {
            profile_path,
            proxy_path,
            definition,
            installed_dir,
            plan,
            restored,
            expected_binding,
        } => Ok(serde_json::to_value(
            crate::named_tunnel::sources::rebind_named_tunnel_proxy_sources_after_rollback(
                &profile_path,
                &proxy_path,
                &definition,
                installed_dir.as_deref(),
                &plan,
                &restored,
                &expected_binding,
            )?,
        )?),
        Request::FileSectionSources { path, section, arg } => Ok(serde_json::to_value(
            spike_core::profile::profile_section_source_catalog(&path, &section, arg.as_deref())
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::CachedSectionView {
            path,
            cache_dir,
            installed_dir,
            section,
            arg,
            expected_binding,
        } => cached_editor_request(move || async move {
            crate::section::preview::read_cached_section_view(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &section,
                arg.as_deref(),
                expected_binding.as_deref(),
            )
            .await
        }),
        Request::CachedRuleResource {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
            declaration,
        } => cached_editor_request(move || async move {
            serde_json::to_value(
                crate::section::preview::read_cached_rule_resource(
                    &path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    &expected_binding,
                    &declaration,
                )
                .await?,
            )
            .context("serialize rule resource")
        }),
        Request::CachedLocalRuleResource {
            cache_dir,
            installed_dir,
            expected_binding,
            namespace_binding,
            resource,
        } => cached_editor_request(move || async move {
            serde_json::to_value(
                crate::section::preview::read_cached_resolved_local_rule_resource(
                    &cache_dir,
                    installed_dir.as_deref(),
                    expected_binding.as_deref(),
                    namespace_binding.as_deref(),
                    &resource,
                )
                .await?,
            )
            .context("serialize rule resource")
        }),
        Request::CachedEditableRuleResource {
            cache_dir,
            installed_dir,
            expected_binding,
            mut request,
        } => cached_editor_request(move || async move {
            request.declaration.installed_dir.clone_from(&installed_dir);
            crate::section::preview::read_cached_editable_rule_resource(
                &cache_dir,
                installed_dir.as_deref(),
                expected_binding.as_deref(),
                &request,
            )
            .await
        }),
        Request::CachedRuleResourceSources {
            cache_dir,
            installed_dir,
            expected_binding,
            mut request,
        } => cached_editor_request(move || async move {
            request.declaration.installed_dir.clone_from(&installed_dir);
            crate::section::preview::read_cached_rule_resource_sources(
                &cache_dir,
                installed_dir.as_deref(),
                &expected_binding,
                &request,
            )
            .await
        }),
        Request::PlanCachedRuleResourceEdit {
            cache_dir,
            installed_dir,
            expected_binding,
            mut request,
        } => cached_editor_request(move || async move {
            request
                .navigation
                .declaration
                .installed_dir
                .clone_from(&installed_dir);
            crate::section::preview::plan_cached_rule_resource_edit(
                &cache_dir,
                installed_dir.as_deref(),
                &expected_binding,
                &request,
            )
            .await
        }),
        Request::ValidateCachedRuleResourceChanges {
            path,
            cache_dir,
            installed_dir,
            environment_binding,
            documents,
            ruleset_name,
        } => cached_editor_request(move || async move {
            crate::section::preview::validate_cached_rule_resource_changes(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &environment_binding,
                &documents,
                ruleset_name.as_deref(),
            )
            .await?;
            Ok(json!({"valid": true}))
        }),
        Request::CachedSourceDocument {
            path,
            cache_dir,
            installed_dir,
            section,
            arg,
            source_id,
            expected_binding,
        } => cached_editor_request(move || async move {
            crate::section::preview::read_cached_source_document(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &section,
                arg.as_deref(),
                &source_id,
                &expected_binding,
            )
            .await
        }),
        Request::PrepareCopiedNamedTunnelProxy {
            path,
            proxy_path,
            cache_dir,
            installed_dir,
            definition,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::named_tunnel::sources::prepare_copied_named_tunnel_proxy(
                    &path,
                    &proxy_path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    definition,
                )
                .await?,
            )?)
        }),
        Request::PrepareNewNamedTunnelProxy {
            path,
            proxy_path,
            cache_dir,
            installed_dir,
            definition,
        } => cached_editor_request(move || async move {
            Ok(serde_json::to_value(
                crate::section::preview::prepare_new_named_tunnel_proxy(
                    &path,
                    &proxy_path,
                    &cache_dir,
                    installed_dir.as_deref(),
                    definition,
                )
                .await?,
            )?)
        }),
        Request::CachedNamedSectionNames {
            path,
            cache_dir,
            installed_dir,
            section,
            expected_binding,
        } => cached_editor_request(move || async move {
            crate::section::preview::read_cached_named_section_names(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &section,
                expected_binding.as_deref(),
            )
            .await
        }),
        Request::FileSectionSource { path, section, arg } => {
            let profile = spike_core::profile::parse_file(&path, &ParseOptions::default())?;
            let source = spike_core::profile::profile_section_view_source(
                &profile,
                &section,
                arg.as_deref(),
                None,
            )
            .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::InitializeManagedLinkedDocument {
            original_path,
            original_source,
            candidate_path,
            sections,
            editable_sections,
            cache_dir,
            installed_dir,
        } => cached_editor_request(move || async move {
            crate::section::preview::initialize_managed_linked_document(
                &original_path,
                &original_source,
                &candidate_path,
                &sections,
                &editable_sections,
                &cache_dir,
                installed_dir.as_deref(),
            )
            .await
        }),
        Request::PrepareCachedManagedLinkedCopy { request } => {
            cached_editor_request(move || async move {
                Box::pin(crate::unlink::transaction::prepare_cached_managed_linked_copy(&request))
                    .await
            })
        }
        Request::InitializeBoundManagedLinkedDocument {
            request,
            candidate_path,
            candidate_identity,
        } => cached_editor_request(move || async move {
            Box::pin(
                crate::unlink::transaction::initialize_bound_managed_linked_document(
                    &request,
                    &candidate_path,
                    candidate_identity,
                ),
            )
            .await
        }),
        Request::PrepareCachedLinkedCopy {
            path,
            cache_dir,
            installed_dir,
            sections,
            expected_binding,
        } => cached_editor_request(move || async move {
            Box::pin(crate::unlink::transaction::prepare_cached_linked_copy(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &sections,
                &expected_binding,
            ))
            .await
        }),
        Request::RuleResourceErrorIds {
            path,
            cache_dir,
            installed_dir,
        } => cached_editor_request(move || async move {
            crate::section::preview::rule_resource_error_ids(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
            )
            .await
        }),
        Request::ValidateCachedDocument {
            path,
            cache_dir,
            installed_dir,
            expected_binding,
        } => cached_editor_request(move || async move {
            crate::section::preview::validate_cached_document(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                expected_binding.as_deref(),
            )
            .await
        }),
        Request::ValidateCachedDocumentEdit {
            path,
            cache_dir,
            installed_dir,
            edited_paths,
            expected_guard,
            allowed_error_ids,
        } => cached_editor_request(move || async move {
            crate::section::preview::validate_cached_document_edit(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &edited_paths,
                expected_guard.as_deref(),
                allowed_error_ids.as_deref(),
            )
            .await
        }),
        Request::ValidateCachedSection {
            path,
            cache_dir,
            installed_dir,
            section,
            arg,
            expected_binding,
        } => cached_editor_request(move || async move {
            crate::section::preview::validate_cached_section(
                &path,
                &cache_dir,
                installed_dir.as_deref(),
                &section,
                arg.as_deref(),
                expected_binding.as_deref(),
            )
            .await
        }),
        Request::FileEditorNamespaceInfo {
            path,
            installed_dir,
        } => crate::section::preview::file_editor_namespace_info(&path, installed_dir.as_deref()),
        Request::FileErrors { path } => {
            let profile = spike_core::profile::parse_file(&path, &ParseOptions::default())?;
            let errors = crate::section::preview::document_errors(&profile);
            Ok(json!({ "errors": errors }))
        }
        Request::DocumentInfo { source } => {
            let managed = spike_core::profile::profile_source_metadata(&source)
                .map_err(|error| anyhow!(error))?
                .iter()
                .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"));
            let profile = match parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            ) {
                Ok(profile) => profile,
                Err(error) => {
                    let line = error.line();
                    return Ok(
                        json!({ "managed": managed, "sections": [], "syntax_valid": false, "syntax_error_line": line }),
                    );
                }
            };
            let sections: Vec<_> = profile.sections.iter().map(|section| {
                let includes: Vec<_> = section.entries.iter().filter_map(|entry| {
                    if let spike_core::profile::Entry::Include { paths, .. } = entry {
                        Some(paths.iter().map(String::as_str))
                    } else { None }
                }).flatten().collect();
                let local_declarations = section.entries.iter().filter(|entry| matches!(entry,
                    spike_core::profile::Entry::KeyValue { .. }
                    | spike_core::profile::Entry::Named { .. }
                    | spike_core::profile::Entry::List { .. }
                )).count();
                json!({ "name": section.name, "arg": section.arg, "includes": includes, "local_declarations": local_declarations })
            }).collect();
            Ok(
                json!({ "managed": managed, "sections": sections, "syntax_valid": true, "syntax_error_line": null }),
            )
        }
        Request::PreviewPolicyRename {
            source,
            line,
            expected_raw_line,
            name,
        } => {
            let result = rename_policy_profile_entries(&source, line, &expected_raw_line, &name)
                .map_err(|error| anyhow!(error))?;
            Ok(serde_json::to_value(result)?)
        }
        Request::RenamePolicy {
            source,
            line,
            expected_raw_line,
            name,
            allow_external_references,
        } => {
            let result = rename_policy_profile_entries(&source, line, &expected_raw_line, &name)
                .map_err(|error| anyhow!(error))?;
            ensure!(
                !result.external_references || allow_external_references || result.source == source,
                "renaming requires acknowledgement that external documents and scripts are not updated"
            );
            Ok(serde_json::to_value(result)?)
        }
        Request::AddGroupEntry {
            source,
            name,
            definition,
        } => Ok(json!({
            "source": add_group_profile_entry(&source, &name, &definition).map_err(|error| anyhow!(error))?,
        })),
        Request::DuplicateGroupEntry {
            source,
            line,
            expected_raw_line,
            name,
            definition,
        } => Ok(json!({
            "source": duplicate_group_profile_entry(&source, line, &expected_raw_line, &name, &definition).map_err(|error| anyhow!(error))?,
        })),
        Request::DeleteGroupEntry {
            source,
            line,
            expected_raw_line,
        } => Ok(json!({
            "source": delete_group_profile_entry(&source, line, &expected_raw_line).map_err(|error| anyhow!(error))?,
        })),
        Request::GroupSchema {} => Ok(json!({
            "creation_types": GROUP_TYPES.iter().filter(|schema| !matches!(schema.name, "ssid" | "url"))
                .map(|schema| schema.name).collect::<Vec<_>>(),
            "types": GROUP_TYPES.iter().map(|schema| json!({
                "name": schema.name,
                "parameters": schema.params,
                "editor_parameters": group_editor_parameters(schema.name, schema.params),
                "primary_parameters": group_editor_primary_parameters(schema.name),
                "requires_member": schema.requires_member,
            })).collect::<Vec<_>>(),
            "common_parameters": COMMON_GROUP_PARAMS,
            "parameter_defaults": {"update-interval": DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS.to_string()},
            "parameter_choices": (["include-all-proxies", "hidden", "no-alert", "evaluate-before-use", "persistent"]
                .into_iter().map(|key| (key, ["true", "false"]))
                .collect::<std::collections::BTreeMap<_, _>>()),
        })),
        Request::ParseGroup { body } => Ok(serde_json::to_value(
            parse_group_definition(&body).map_err(|error| anyhow!(error))?,
        )?),
        Request::SerializeGroup { definition } => Ok(json!({
            "body": serialize_group_definition(&definition).map_err(|error| anyhow!(error))?,
        })),
        Request::GroupNetworkConditions { definition } => {
            Ok(serde_json::to_value(group_network_conditions(&definition))?)
        }
        Request::ReplaceGroupNetworkConditions {
            definition,
            conditions,
        } => Ok(serde_json::to_value(
            replace_group_network_conditions(&definition, &conditions)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::GroupMemberSelection { definition } => {
            let body = serialize_group_definition(&definition).map_err(|error| anyhow!(error))?;
            let parsed = parse_group_body(&body).map_err(|error| anyhow!(error))?;
            let schema = lookup_group_type(&parsed.type_name)
                .ok_or_else(|| anyhow!("unknown group type"))?;
            let parameter = |key: &str| {
                parsed
                    .params
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, value)| value.as_str())
            };
            let included = parameter("include-all-proxies").is_some_and(|value| {
                matches!(
                    value.to_ascii_lowercase().as_str(),
                    "true" | "yes" | "on" | "1"
                )
            });
            let external = parameter("policy-path").is_some_and(|value| !value.is_empty());
            let groups = parameter("include-other-group")
                .is_some_and(|value| value.split(',').any(|name| !name.trim().is_empty()));
            Ok(
                json!({"can_continue": !schema.requires_member || !parsed.members.is_empty()
                || included || external || groups}),
            )
        }
        Request::GroupEntries { source } => {
            let profile = parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )?;
            Ok(json!({
                "entries": group_profile_entries(&source).map_err(|error| anyhow!(error))?,
                "policies": profile.all_policy_names(),
            }))
        }
        Request::UpdateGroupEntry {
            source,
            line,
            expected_raw_line,
            definition,
        } => Ok(json!({
            "source": update_group_profile_entry(&source, line, &expected_raw_line, &definition)
                .map_err(|error| anyhow!(error))?,
        })),
        Request::ImportShareLinks { text } => Ok(json!({
            "imports": spike_core::runtime::import_share_links(&text),
        })),
        Request::ShareableProxyLine { path, name } => {
            let catalog = spike_core::profile::profile_section_source_catalog(&path, "Proxy", None)
                .map_err(|error| anyhow!(error))?;
            let line = spike_core::profile::shareable_profile_proxy_line(&catalog, &name)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "line": line }))
        }
        Request::MixedSectionEntries { path, section } => {
            let catalog =
                spike_core::profile::profile_section_source_catalog(&path, &section, None)
                    .map_err(|error| anyhow!(error))?;
            Ok(serde_json::to_value(
                spike_core::profile::mixed_section_entries(&catalog, &path, &section)
                    .map_err(|error| anyhow!(error))?,
            )?)
        }
        Request::PlanMixedSectionEdit {
            path,
            section,
            mutation,
        } => {
            let catalog =
                spike_core::profile::profile_section_source_catalog(&path, &section, None)
                    .map_err(|error| anyhow!(error))?;
            Ok(serde_json::to_value(
                spike_core::profile::plan_mixed_section_edit(&catalog, &path, &section, &mutation)
                    .map_err(|error| anyhow!(error))?,
            )?)
        }
        Request::ProxySchema {} => Ok(json!({
            "types": PROXY_TYPES.iter().map(|schema| {
                let presentation = spike_core::profile::proxy_editor_presentation(&ProxyDefinition {
                    protocol: schema.name.into(), server: None, port: None,
                    positional: Vec::new(), parameters: Vec::new(),
                }).expect("registered proxy protocol");
                json!({
                "name": schema.name,
                "layout": match schema.layout {
                    ProxyLayout::ServerPort => "server_port",
                    ProxyLayout::ParamsOnly => "params_only",
                    ProxyLayout::TypeOnly => "type_only",
                },
                "required_parameters": schema.required_params,
                "optional_parameters": schema.optional_params,
                "supports_udp_flag": schema.supports_udp_flag,
                "editor_parameters": presentation.editor_parameters,
                "advanced_editor_parameters": presentation.advanced_editor_parameters,
                "parameter_choices": presentation.parameter_choices,
                "refresh_parameters": presentation.refresh_parameters,
                "repeatable_parameters": presentation.repeatable_parameters,
                "default_values": presentation.default_values,
                "optional_credentials": presentation.optional_credentials,
            })}).collect::<Vec<_>>(),
            "common_parameters": COMMON_PROXY_PARAMS,
            "credential_parameters": ["username", "password"],
            "parameter_choices": PROXY_TYPES.iter()
                .flat_map(|schema| schema.required_params.iter().chain(schema.optional_params.iter()))
                .chain(COMMON_PROXY_PARAMS.iter())
                .filter_map(|key| proxy_parameter_choices(key).map(|choices| (*key, choices)))
                .collect::<std::collections::BTreeMap<_, _>>(),
        })),
        Request::ProxyEditorPresentation { definition } => {
            let presentation = spike_core::profile::proxy_editor_presentation(&definition)
                .ok_or_else(|| anyhow!("Unknown proxy protocol"))?;
            Ok(serde_json::to_value(presentation)?)
        }
        Request::ParseWebsocketHeaders { value } => {
            let headers =
                spike_core::profile::parse_websocket_headers(&value).map_err(anyhow::Error::msg)?;
            Ok(json!({"headers": headers}))
        }
        Request::SerializeWebsocketHeaders { headers } => {
            let value = spike_core::profile::serialize_websocket_headers(&headers)
                .map_err(anyhow::Error::msg)?;
            Ok(json!({"value": value}))
        }
        Request::ParseProxyHeaders { value } => {
            let headers = spike_core::runtime::parse_proxy_headers(&value)?;
            Ok(
                json!({"headers": headers.into_iter().map(|header| [header.name, header.value]).collect::<Vec<_>>()}),
            )
        }
        Request::SerializeProxyHeaders { headers } => {
            let headers = headers
                .into_iter()
                .map(|[name, value]| spike_core::runtime::ProxyHeader { name, value })
                .collect::<Vec<_>>();
            Ok(json!({"value": spike_core::runtime::serialize_proxy_headers(&headers)?}))
        }
        Request::ParseProxy { body } => {
            let definition = parse_proxy_definition(&body).map_err(|error| anyhow!(error))?;
            Ok(serde_json::to_value(definition)?)
        }
        Request::SerializeProxy { definition } => {
            let body = serialize_proxy_definition(&definition).map_err(|error| anyhow!(error))?;
            Ok(json!({ "body": body }))
        }
        Request::ProxyEntries { source } => {
            let entries = proxy_profile_entries(&source).map_err(|error| anyhow!(error))?;
            Ok(json!({ "entries": entries }))
        }
        Request::UpdateProxyEntry {
            source,
            line,
            expected_raw_line,
            definition,
        } => {
            let source = update_proxy_profile_entry(&source, line, &expected_raw_line, &definition)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::AddProxyEntry {
            source,
            name,
            definition,
        } => {
            let source = add_proxy_profile_entry(&source, &name, &definition)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::DuplicateProxyEntry {
            source,
            line,
            expected_raw_line,
            name,
            definition,
        } => {
            let source = duplicate_proxy_profile_entry(
                &source,
                line,
                &expected_raw_line,
                &name,
                &definition,
            )
            .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::DeleteProxyEntry {
            source,
            line,
            expected_raw_line,
        } => {
            let source = delete_proxy_profile_entry(&source, line, &expected_raw_line)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        _ => unreachable!("section_dispatch handles all earlier request variants"),
    }
}
