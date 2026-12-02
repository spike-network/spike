#ifndef SPIKE_FFI_H
#define SPIKE_FFI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SpikeRuntime SpikeRuntime;

/*
 * Creates a runtime from a UTF-8 JSON configuration object. On failure, the
 * returned pointer is NULL and error_out receives an owned UTF-8 string.
 * Optional listen overrides every data listener host. If absent, Profile
 * addresses are preserved; unspecified proxy addresses still use loopback.
 * The host-owned dashboard control endpoint remains loopback-only.
 * Optional log_directory enables a process-lifetime file sink alongside the
 * runtime event log. The first directory wins across runtime restarts; file
 * I/O failures silently disable this sink without affecting the runtime.
 * Optional disable_default_mixed_listener (default false) suppresses only the
 * automatic mixed 6152 fallback when no proxy listener is declared. Explicit
 * profile/startup and LAN listeners remain enabled; this is not a proxy-service
 * disable switch. Effective configuration and reload retain this startup policy.
 */
SpikeRuntime *spike_runtime_create(const char *config_json, char **error_out);

/*
 * BORROWS tun_descriptor for this call; the runtime takes a CLOEXEC duplicate.
 * The caller closes its original on both success and failure. It must remain
 * open until return. Requires tun=true and helper_managed_tun=true; incompatible
 * with packet_tunnel_socket and tun_auto_route. No implicit device fallback.
 */
SpikeRuntime *spike_runtime_create_with_tun(const char *config_json, int tun_descriptor, char **error_out);

/*
 * Error envelopes. Every char * result is {ok,result?,error?,code?,args?}.
 * error is the full English chain for logs. code is a stable catalog code
 * (docs/reference/error-codes.md); args is a string-to-string object holding
 * that code's arguments and is omitted when empty. Translate from code+args,
 * falling back to error for unknown or absent codes.
 *
 * The _ex constructors behave exactly like spike_runtime_create and
 * spike_runtime_create_with_tun, except that on failure error_out receives
 * that envelope JSON ({ok:false,error,code?,args?}) instead of the bare
 * message. Release it with spike_string_free.
 *
 * Internal failures. No Rust panic crosses these functions when the library
 * is built with panic=unwind (the release-ffi profiles). The call that was
 * running returns code=core.panicked; afterwards the runtime is stopped and
 * every request, readiness wait, create and editor call returns
 * code=core.poisoned. Both carry args.restart="process" (the process must be
 * restarted, a new runtime in the same process is refused), args.report_path
 * (the crash report JSON under <log_directory or state_dir>/crash-reports/,
 * mode 0600) and args.location when known. spike_runtime_next_event also
 * delivers one event with kind "core.panicked" (severity "error") before the
 * stream closes. spike_runtime_shutdown, _force_shutdown and _destroy stay
 * safe to call on a failed runtime. No symbol was added for this.
 */
SpikeRuntime *spike_runtime_create_ex(const char *config_json, char **error_out);
SpikeRuntime *spike_runtime_create_with_tun_ex(const char *config_json, int tun_descriptor, char **error_out);

/* BORROWS the descriptor for this call; Core owns a CLOEXEC duplicate. */
char *spike_runtime_attach_helper_tun(SpikeRuntime *runtime, const char *plan_json, int tun_descriptor);
/* BORROWS a connected AF_UNIX/SOCK_DGRAM descriptor carrying raw IP packets.
 * Core duplicates it CLOEXEC, protects outbound traffic using plan_json, and
 * never creates a socket path or waits for a handshake. Detach with the same
 * spike_runtime_detach_helper_tun function. Supported on macOS only. */
char *spike_runtime_attach_packet_tunnel(SpikeRuntime *runtime, const char *plan_json, int packet_descriptor);
char *spike_runtime_detach_helper_tun(SpikeRuntime *runtime);


/* Plan preparation does not alter system routes, interfaces, or DNS.
 * Returns the standard {ok,result,error,code?,args?} envelope; release with spike_string_free.
 * code=network_unavailable means no usable physical outlet on macOS/Windows;
 * command failures, malformed route output and conflicting routes have no such code.
 */
char *spike_tun_prepare(const char *config_json);

/* dhcp_schema returns five source-only fields and a capability notice, without
 * claiming a DHCP service or undocumented defaults. dhcp_entries {source},
 * update_dhcp_source {source,changes,declarations}, validate_dhcp_file {path}
 * preserve physical formatting, conditions and unknown fields; validate known
 * values and expanded local sources without running a DHCP server.
 * Offline codec: document_info {source} returns {managed, sections, syntax_valid,
 * syntax_error_line}. Managed metadata is recognized even in malformed documents;
 * parse failures return no sections and expose only an error line, not source text.
 * Each section includes its name, include paths, and local declaration count
 * without resolving includes.
 * module_source_info {source} returns module metadata and decoded argument defaults
 * without expanding includes or evaluating requirement/platform directives.
 * plan_profile_import {path} returns {main_file, files:[{relative_path, data_base64}]}
 * with bounded local dependencies and unchanged source bytes; does not write files.
 * file_errors {path} returns {errors} after expanding local includes; remote sources
 * are not downloaded and ruleset resources are not checked.
 * file_policy_names {path} returns {policies} from the main profile and expanded
 * local includes. Remote resources are not downloaded.
 * file_dns_script_names {path} returns {names} of DNS scripts from local sources,
 * using the runtime declaration grammar without loading or executing scripts.
 * file_section_source {path, section, arg?} returns {source}, a synthesized read-only
 * General/Proxy/Proxy Group/Rule/Host/Script/Scripting/MITM and URL/Header/Body Rewrite,
 * Map Local/Port Forwarding in local include order. MITM and rewrite/mapping views
 * keep separate section blocks to retain declaration and ordering boundaries.
 * This is a viewing projection, not a writable document. Unresolved includes fail.
 * Runtime read_profile_section_view {profile_path,expected_revision?,section,arg?}
 * returns {profile_path,revision,section,arg,source,policies,dns_script_names,remote_sources} from
 * the immutable loaded snapshot, without disk, cache, network or script access.
 * remote_sources contains {id,host,index,read_only,source}; ids identify origins
 * without exposing URL credentials or query strings. These are read-only section
 * projections, not original writable documents. Raw source is private editor data:
 * never log it or expose this command through the public Control API.
 * cached_section_view {path,cache_dir,installed_dir?,section,arg?,expected_binding?}
 * reads bounded local and cached inputs without starting a runtime or fetching.
 * Runtime read_cached_profile_section_view uses the owning runtime's directories
 * and accepts {profile_path,section,arg?,expected_binding?}. Both return kind=cached,
 * revision=null and an opaque binding; loaded views return kind=loaded. Cached
 * projections remain read-only; missing dependencies and stale bindings fail.
 * Runtime read_profile_source_document {profile_path,expected_revision,section,arg?,source_id}
 * reads a retained remote include verbatim from the immutable embedded snapshot.
 * Runtime read_cached_profile_source_document {profile_path,section,arg?,source_id,expected_binding}
 * and static cached_source_document {path,cache_dir,installed_dir?,section,arg?,source_id,expected_binding}
 * read only the matching cached generation/input binding. Replies carry kind,
 * revision, binding (cached only), profile_path, section, arg, id, read_only and source.
 * Source ids must belong to the requested section; no arbitrary URL is accepted.
 * Section source rows advertise document_available, including empty origins.
 * Runtime read_profile_rule_resource {profile_path,expected_revision,declaration}
 * reads retained remote RULE-SET / DOMAIN-SET text or built-in members, without I/O.
 * read_cached_profile_rule_resource {profile_path,expected_binding,declaration} and
 * static cached_rule_resource {path,cache_dir,installed_dir?,expected_binding,declaration}
 * cached_local_rule_resource {cache_dir,installed_dir?,expected_binding?,resource:
 * {navigation:{declaration,selections,refresh?},selections?}} validates a physical
 * ancestor chain ending in a remote reference before entering cache-only navigation.
 * Returns {document,binding,local_selections}; descendants are read-only. Subsequent
 * reads must reuse binding and normalized local_selections. No download or write.
 * use only a pinned cache generation. Declaration is {section,arg?,source_id?,line,
 * expected_raw_line,source_path?,selections?}; source_path is only for cached physical selections.
 * selections contains at most 16 {expected_path,expected_binding,line,expected_raw_line}
 * parent declarations. Every ancestor is checked against the same revision/cache binding.
 * Named, retained remote and built-in descendants remain read-only; local paths are rejected.
 * No arbitrary resource URL is accepted. Replies use the rule resource document
 * shape, are always read-only, and identify remote resources by an opaque path.
 * Raw documents are private editor data and must never be logged or published.
 * read_rule_resource_sources {declaration,selections?,expected_resource_path,expected_binding,source_path?}
 * lists bound named resource sources and optionally reads one physical source.
 * A local navigation selection may use source_path with line=0 and an empty raw line
 * to select that source; loaded/cache snapshot navigation rejects such selections.
 * plan_rule_resource_source_edit {resource,expected_source_binding,content} returns
 * a guarded source plan. Named edits preserve other contributions, sections and metadata;
 * configuration, ancestor and original/candidate dependencies enter the transaction.
 * file_section_sources {path,section,arg?} returns {sources,has_remote_sources,documents}.
 * Each source has {path,display_path,read_only,local_declarations}; documents contain
 * guarded original/source snapshots. Reads only physical local files in the profile
 * folder, preserving include ancestry and logical symlink parent resolution.
 * Managed sources protect their descendants; independent local siblings remain editable.
 * Remote includes are reported without downloading. The host must revalidate source
 * membership, preserve section boundaries, and guard all snapshots before saving.
 * plan_file_policy_rename {path, source_path, line, expected_raw_line, name}
 * returns {documents, external_references, declarations_changed, references_changed}.
 * Each document contains {path, original, source}; unchanged documents are included
 * for conflict detection. This command validates a plan and does not write files.
 * plan_file_keystore_rename accepts the same fields and returns the same plan shape,
 * updating used local Keystore declarations and TLS/SSH/MITM references. Documents
 * contain private material and must not be logged or exposed through Control API.
 * preview_editor_keystore_draft {path,cache_dir,installed_dir?,expected_binding?,
 * keystore?} returns the bound certificate/private-key choices without material.
 * read_editor_keystore_draft {path,cache_dir,installed_dir?,expected_binding,keystore}
 * returns {namespace_binding,documents,source} with bound disk originals, candidate
 * documents and the merged Keystore draft view.
 * plan_editor_keystore_draft_rename {path,cache_dir,installed_dir?,expected_binding,
 * source_path,line,expected_raw_line,name,keystore?} returns a rename plan plus
 * namespace_binding. Its originals are candidate text when a draft is supplied;
 * they are not publication guards. These private documents contain key material.
 * resolve_editor_keystore_draft_selections {path,cache_dir,installed_dir?,
 * expected_binding,keystore,since_step,values:[string|null]} returns {values},
 * applying validated rename steps since the cursor with ASCII name matching.
 * This updates UI selections without requiring a valid or compiled node form.
 * plan_editor_proxy_keystore_edit {path,cache_dir,installed_dir?,expected_binding,
 * node,keystore,acknowledge_shared_references?} composes a bound node/tunnel and
 * Keystore draft into one private batch and reports affected shared consumers.
 * verify_editor_proxy_keystore_edit {plan,published?,restored?,runtime_reloaded?}
 * checks original, published or restored state; published/restored are mutually
 * exclusive identity records. Shared edits require confirmation before writes.
 * These calls do not publish; the host owns all-file rollback and window rebinding.
 * validate_section_edit {original, source, section, arg?} preserves unrelated sections
 * and file metadata while applying offline source validation. For Rule edits,
 * validates syntax without resolving policy references; callers must also use
 * file_errors on the complete expanded profile and roll back new errors.
 * general_entries {source} returns local key/value declarations and annotations.
 * rule_entries {source} returns physical rules with conditions, definitions and errors.
 * host_entries {source} returns physical mappings with conditions, kind and errors.
 * script_entries {source,section?} returns physical Script/Scripting declarations
 * with ordered parameters, conditions and offline inspection errors.
 * script_schema {} returns {types,fields} with runtime defaults and capability.
 * serialize_script {definition:{parameters:[[key,value]],raw_body:null|string}}
 * returns {body} without reading files, fetching resources or executing scripts.
 * update_script_entry {source,line,expected_raw_line,name,definition},
 * delete_script_entry {source,line,expected_raw_line},
 * move_script_entry {source,line,expected_raw_line,direction}, and
 * add_script_entry {source,name,definition,section,before_line?,expected_raw_line?}
 * return {source}. Moves stay within one section. Unchanged edits retain bytes.
 * Callers must validate the complete local profile and roll back new reference
 * errors before saving; remote rulesets and module script references are not checked.
 * serialize_host {definition:{name,value}} returns {body,kind} using runtime grammar.
 * update_host_entry {source,line,expected_raw_line,definition}, delete_host_entry
 * {source,line,expected_raw_line}, move_host_entry {source,line,expected_raw_line,direction}
 * and add_host_entry {source,definition,before_line?,expected_raw_line?} return {source}.
 * Host moves stay within one section; inserts default to the section end.
 * Callers must validate the expanded file for DNS script references before saving.
 * rule_schema {} returns {types,flags}; rule_modifiers {body} parses quoted modifier CSV.
 * cached_named_section_names {path,cache_dir,installed_dir?,section,expected_binding?}
 * returns {kind,profile_path,revision,binding,section,names} from pinned local sources.
 * Private runtime commands read_profile_named_section_names {profile_path,expected_revision?,section}
 * and read_cached_profile_named_section_names {profile_path,section,expected_binding?} use
 * the loaded snapshot or pinned cache respectively; no resources are downloaded.
 * ruleset_schema {} returns member rule types/flags without FINAL/pre-matching.
 * ruleset_entries {source,name} reads ordered physical members without policy; each
 * entry's comment holds its inline comment text without the delimiter, or null.
 * serialize_ruleset {definition:{rule_type,value,modifiers}} validates member fields.
 * edit_ruleset_entry {source,name,mutation:{operation,...}} supports add/update/delete/move;
 * line mutations require expected_raw_line, and add accepts before_line plus expected_raw_line
 * and an optional single-line comment written as a trailing `// comment`. update accepts an
 * optional comment too: absent or null keeps it, "" removes it, and a changed one keeps its
 * delimiter. Members disabled behind `#` are not updated in place.
 * validate_ruleset_file {path,name,installed_dir?} validates local/installed sources without fetching.
 * serialize_rule {definition} returns {body} with rule syntax/value validation.
 * update_rule_entry {source,line,expected_raw_line,definition}, delete_rule_entry
 * {source,line,expected_raw_line}, move_rule_entry {source,line,expected_raw_line,direction}
 * and add_rule_entry {source,definition,before_line?,expected_raw_line?,comment?} return {source};
 * comment is kept as a trailing `// comment` on the inserted rule.
 * Moves stay within one section; inserts default to before FINAL. Complete-profile
 * policy references must be checked by the caller before writing these source edits.
 * update_general_entry_values {source,changes:[{line,expected_raw_line,value}]}
 * updates individual General declarations, retaining conditions, comments and order.
 * update_general_values {source,changes:[{key,expected_value,value}]} updates physical
 * lines; null value removes a declaration while retaining its inline comment.
 * general_schema {} returns typed fields and declared capability status/reason.
 * migrate_general_proxy_listeners {source,mixed_port_override?,startup_overrides?} returns {source};
 * normalizes unambiguous numeric legacy ports with optional interfaces into
 * canonical draft declarations only when effective data/control bindings are unchanged.
 * general_service_preview {source} returns {state,listener_source,notices} for
 * physical General declarations, without credentials, fetching or activation.
 * public_proxy_needs_access_guard warns about public proxy declarations without
 * LAN restriction; startup authentication and complete sources are not assumed.
 * proxy_listen_entries {protocol,value} returns {addresses:[string]}; protocol is
 * HTTP or SOCKS5. serialize_proxy_listen_entries {protocol,baseline,addresses}
 * returns {value}, retaining the exact baseline when entries are unchanged.
 * Entries are physical address tokens, not effective listeners; each row accepts
 * one address. Empty addresses removes the declaration, not the default mixed
 * listener. Per-listener credentials are unsupported. Neither command activates
 * listeners, resolves aliases or writes files; errors do not echo field values.
 * proxy_listener_fields {protocol,value} returns {listeners:[{address,credential}]};
 * serialize_proxy_listener_fields {protocol,baseline,listeners} returns {value}.
 * proxy_listener_remote_access {protocol,value} returns {state} (absent/disabled/enabled/mixed).
 * set_proxy_listener_remote_access {protocol,baseline,enabled} returns {value};
 * only changes endpoint scope, retaining credentials, family and ports; creates no listeners.
 * general_proxy_remote_access {source,mixed_port_override?,startup_overrides?} returns
 * {state,editable,startup_needs_access_guard,unavailable_reason}; the reason is null
 * when editable, otherwise needs_sources/needs_declarations/invalid_values/
 * no_listeners/derived_listener/legacy_declarations/lan_sharing, without source values.
 * set_general_proxy_remote_access {source,mixed_port_override?,startup_overrides?,enabled} returns {source};
 * startup_overrides carries optional mixed_port/http_port/socks_port/wifi_http_port/
 * wifi_socks_port, using runtime precedence. Its mixed_port wins over the legacy
 * mixed_port_override; overrides are never written to the physical source.
 * canonical source drafts and their derived mixed listener are edited together,
 * retaining ports and binding families. Ambiguous, legacy, LAN-share and absent
 * declarations require complete configuration editing; startup-only sets are not editable.
 * These private editor commands keep full HTTP credentials separate from address
 * fields, reject SOCKS5 credentials and check the Profile roundtrip. Unchanged
 * fields retain the exact baseline. Credentials are local editing material only:
 * never log or expose them through public diagnostics. Neither command activates
 * listeners or writes files; errors do not echo field values.
 * Includes, conditions, duplicates and invalid values return incomplete states;
 * this is not an effective runtime preview or authorization to publish a draft.
 * plan_profile_trash {directory,path,protected_paths} returns a local reference
 * and content/identity snapshot. validate_profile_trash_plan {plan,protected_paths}
 * rechecks the inventory, source snapshots and active/startup bindings, rejects
 * referenced files, and returns {valid:true}. Neither command moves any file.
 * plan_profile_rename {directory,path,name,protected_paths} returns destination,
 * physical documents with original/updated source, identities and hashes, and
 * affected profile paths. validate_profile_rename_plan {plan,protected_paths}
 * rechecks the complete plan. Neither command writes files or switches runtime
 * bindings. Argument-generated paths that cannot be safely edited are rejected.
 * testing_schema {} returns {fields:[{key,kind,sensitive,default_value}]};
 * testing_entries {source} reads physical declarations. update_testing_source
 * {source,changes,declarations,fragment?:false} preserves comments, conditions
 * and include lines; fragment mode validates local fields. validate_testing_file
 * {path} checks the expanded configuration with the throughput settings parser.
 * Editing never starts a throughput test or accesses test URLs. Requests may
 * contain private URL queries; never log their sources, changes or responses.
 * tailscale_schema {} returns {fields:[{key,kind,sensitive}]}; tailscale_entries
 * {source,name} reads exactly one named section. update_tailscale_source
 * {source,name,changes,declarations,fragment?:false} retains physical formatting;
 * fragment mode permits required values in other files. validate_tailscale_file
 * {path,name} validates the expanded section with the runtime parser without
 * network access, daemon startup or interactive login. Auth keys are sensitive.
 * file_section_source/validate_section_edit require arg for Tailscale sections.
 * mtproto_schema {} returns {fields:[{key,kind,sensitive}]}; mtproto_entries
 * {source} returns physical declarations. update_mtproto_source {source,changes,
 * declarations,fragment?} retains source formatting and validates listener fields;
 * fragment defaults to false (complete validation). validate_mtproto_file {path}
 * validates the expanded local configuration without opening listeners.
 * wireguard_schema {} returns {fields,peer_fields}; wireguard_entries {source,name}
 * returns declarations from exactly one named section, retaining raw lines and
 * annotations. parse_wireguard_peers {value} returns peers with effective fields
 * and ordered parameters:[[key,value]], preserving duplicates and case precedence;
 * serialize_wireguard_peers {peers} updates effective fields in those parameters
 * and returns {value} after runtime parser and
 * semantic round-trip validation. update_wireguard_source {source,name,changes,
 * declarations,fragment?:false} returns {source}; fragment mode validates local
 * fields while permitting required fields in other physical sources.
 * validate_wireguard_file {path,name} validates the expanded named configuration
 * before publishing a fragment edit, without sockets or network access.
 * Changes use {key,expected_value,value}, and
 * declarations use {line,expected_raw_line,value}. Repeated or conditional keys
 * require declaration edits. Saving validates keys, peers, local addresses and
 * tunnel DNS routes without sockets or network access. Complete-file validation
 * and transactional reload remain mandatory. Includes must be resolved to their
 * source before editing; repeated matching headers are not flattened. WireGuard
 * file_section_source/validate_section_edit require arg equal to the section name;
 * document_info sections include nullable arg. Private and preshared keys are
 * sensitive; never log these local editor requests or responses.
 * mitm_schema {} returns {fields:[{key,kind,sensitive}]}; mitm_entries {source}
 * returns physical declarations including conditions and raw lines. These contain
 * CA secrets and must not be logged or displayed unmasked.
 * mitm_source_configuration {source} returns {settings,hostnames,disabled_hostnames}
 * using runtime declaration precedence/defaults without expanding sources or
 * evaluating conditions; settings is null without MITM. Contains private CA data.
 * file_mitm_ca_material {path} returns {material:{encoded,password}} or null material
 * when no CA is declared. Resolves local includes and Keystore references using
 * runtime precedence, without module overlays, downloads or condition evaluation.
 * Invalid references return an error. Private local editor use only; never log it.
 * generate_mitm_ca {} returns {material:{encoded,password},certificate} for a new
 * self-signed ECDSA P-256 CA valid ten years; inspect_mitm_ca {material} validates
 * material as the data plane loads it and returns {certificate}. certificate is
 * {common_name,certificate (DER base64),sha1,sha256 (uppercase hex),not_before,
 * not_after (unix seconds)}. Neither writes files or touches a trust store; the
 * material is private and must never be logged.
 * keystore_entries {source} returns {entries} including private definitions,
 * inferred kinds, physical lines and conditions. parse_keystore_definition {body}
 * returns {parameters:[[key,value]]}; serialize_keystore_definition {definition}
 * returns {body}. keystore_form_values {definition} returns known parameter values;
 * update_keystore_fields {definition,changes:{key:string|null}} returns a definition
 * preserving unknown/duplicate parameters and runtime case precedence; null removes
 * every spelling of that key. edit_keystore_entry {source,mutation} returns {source}:
 * update {line,expected_raw_line,definition}; add {name,definition}; duplicate
 * {line,expected_raw_line,name,definition}; delete {line,expected_raw_line}.
 * Existing names remain fixed. Saving requires expanded-profile reference validation.
 * import_keystore_file {path,kind:p12|openssh-private-key|auto,password?} reads a local
 * regular file up to 1 MiB, validates its identity/key and returns a definition.
 * All Keystore responses are private local-editor data and must never be logged.
 * rewrite_entries {source,section,include_disabled?} returns physical declarations with
 * raw lines, conditions, section boundaries and per-entry engine grammar errors for URL
 * Rewrite, Header Rewrite, Body Rewrite, Map Local and Port Forwarding. Each entry has
 * comment:string|null (trailing inline comment text, parser rules) and
 * comment_delimiter:"//"|"#"|";"|null, plus disabled:bool. include_disabled:true also
 * lists `#`-commented lines the engine grammar accepts as disabled:true, in line order.
 * validate_rewrite_body {section,body} checks a single bare rule through the engine
 * parser without fetching Map Local data, executing jq or validating policy references.
 * rewrite_form_schema {section} returns {fields:[{key,title,kind,choices,
 * default_value,visible_when}]}; jq choices depend on the compiled feature set.
 * new_rewrite_form {section} and parse_rewrite_form {section,body} return a
 * definition {values:{key:string},pairs:[[pattern,replacement]],parameters:[[key,value]]}.
 * serialize_rewrite_form {section,definition} returns {body} after engine grammar
 * validation and semantic round-trip checks. Pairs are ordered Body Rewrite fields;
 * parameters preserve ordered Map Local duplicates. These local forms do not fetch
 * resources, read mapping files, execute jq or bind listeners. Header/data fields
 * may contain secrets: never log form definitions or serialized declarations.
 * edit_rewrite_entry {source,section,mutation} returns source. Mutation operations:
 * update {line,expected_raw_line,body,comment?}; add {body,before_line?,
 * expected_raw_line?,comment?}; delete/duplicate {line,expected_raw_line}; duplicate also
 * accepts a replacement body and comment? while keeping annotations; move
 * {line,expected_raw_line,direction:-1|1}; set_enabled {line,expected_raw_line,enabled}
 * comments an active declaration out with `# ` or restores a disabled one (conditions
 * cannot be disabled). comment absent/null keeps the current comment, "" removes it,
 * other text is written as a trailing `// comment`. Update replaces only the body; delete
 * also accepts a disabled line; other operations never touch disabled lines.
 * Moves stay within a physical section. Complete-profile validation remains mandatory
 * before saving, including port-forwarding policy references and listener collisions.
 * rewrite_source_configuration {source} returns {enabled} using General runtime
 * precedence/defaults, without includes, modules or condition evaluation.
 * update_mitm_values {source,changes:[{key,expected_value,value}]} and
 * update_mitm_entry_values {source,changes:[{line,expected_raw_line,value}]}
 * use the same source-preserving contract as General. Flat edits reject repeated
 * or conditional keys. MITM form checks syntax and boolean shape only; callers
 * must validate the expanded file before saving/activating CA and matching rules.
 * validate_general_values {values,source?} checks changed known values; empty removes overrides.
 * With source, rejects editing conditional or repeated declarations through a flat form.
 * new_document {} returns a minimal source using runtime defaults.
 * local_document_copy {source} removes only top-level managed directives.
 * validate_document_edit {original,source} rejects newly introduced local errors.
 * proxy_schema, parse_proxy {body}, serialize_proxy {definition},
 * proxy_entries {source}, update_proxy_entry {source,line,expected_raw_line,definition}.
 * add_proxy_entry {source,name,definition},
 * duplicate_proxy_entry {source,line,expected_raw_line,name,definition},
 * delete_proxy_entry {source,line,expected_raw_line}.
 * Group commands: group_schema (types includes legacy aliases; creation_types
 * contains canonical choices for new groups), parse_group {body}, serialize_group {definition},
 * group_schema.parameter_defaults supplies display hints, not serialized values.
 * types[].editor_parameters lists fields offered for new declarations by type;
 * it does not remove existing parameters or change serialization/validation.
 * group_member_selection {definition} returns can_continue for the new-group member step;
 * this offline presence check does not resolve sources or change runtime validation.
 * group_network_conditions {definition} returns supported, zero-based parameter_indices and
 * ordered conditions (expression/policy pairs), retaining duplicates.
 * replace_group_network_conditions {definition,conditions} returns a definition;
 * it validates expression syntax and serialization, not policy existence.
 * Only subnet/ssid support this edit; ordinary parameter order is retained.
 * group_entries {source}, update_group_entry {source,line,expected_raw_line,definition}.
 * add_group_entry {source,name,definition},
 * duplicate_group_entry {source,line,expected_raw_line,name,definition},
 * delete_group_entry {source,line,expected_raw_line}.
 * preview_policy_rename {source,line,expected_raw_line,name}; rename_policy with
 * the same fields and optional allow_external_references. External references
 * require explicit acknowledgement. Rename results include source and counts.
 * script_editor_environment {mock_type,declaration?} returns {mock_json}, a mock environment
 * template for one of the seven script types. No scripts are executed.
 * DOMAIN-SET editor commands: domain_set_entries {source}, edit_domain_set_entry
 * {source,mutation:{operation:add|update|delete|move,value?,line?,expected_raw_line?,
 * before_line?,direction?}}. Preserves physical comments and line endings.
 * read_domain_set_resource {path,source_path,section:Rule|Ruleset|Host,arg?,line,
 * expected_raw_line} returns {path,content,binding,read_only,entries} for a local
 * declared resource. plan_domain_set_resource_edit adds
 * {declaration:{path,source_path,section,arg?,line,expected_raw_line},
 * expected_resource_path,expected_binding,content}; returns guarded documents.
 * Neither command writes or downloads; remote resources cannot be edited locally.
 * host_entries includes resource_type:DOMAIN-SET|RULE-SET|null from the core parser.
 * read_rule_resource and plan_rule_resource_edit use the same bound request shape
 * for either DOMAIN-SET or RULE-SET. Documents add resource_type; RULE-SET plans
 * include unchanged snapshots of old and candidate nested local dependencies.
 * read_rule_resource also returns read-only builtin:SYSTEM / builtin:LAN documents
 * with RULE-SET members; edit plans reject these built-in resources.
 * read_nested_rule_resource {declaration,selections:[{expected_path,expected_binding,
 * line,expected_raw_line}],refresh?} returns {document,selections} for bound local
 * child resources. Maximum depth is 16; ancestors, namespace and relative paths
 * are verified. Explicit read refresh rebinds unchanged paths/declarations, never
 * edit plans. plan_nested_rule_resource_edit {navigation,expected_resource_path,
 * expected_binding,content} guards profile, ancestors and nested dependencies.
 * Documents may add ruleset_name for named sections. A unique local source is
 * editable with section-scoped plans; module/merged projections stay read-only.
 * Named references take priority over files, preserve conditions and can recurse
 * across names in the same file. Snapshot/cached named documents are read-only.
 * Managed ancestors stay read-only; remote children require a bound remote view
 * and are never resolved as local filenames or downloaded by this interface.
 * ruleset_resource_entries {source} inspects plain RULE-SET text without a section;
 * value excludes the inline comment, returned as comment like ruleset_entries.
 * edit_ruleset_resource_entry {source,mutation} uses the same typed add/update/delete/
 * move mutation as edit_ruleset_entry, comments included, with inherited policy and no
 * conditions.
 * Script source commands: read_script_source {path,source_path,line,expected_raw_line}
 * returns {path,content,sha256,read_only,kind:local|inline}. For inline code, path is
 * the declaration's source document and the edit preserves its name/annotations.
 * Inline code must remain single-line and retain its script type.
 * plan_script_source_edit adds
 * {expected_script_path,expected_sha256,content} and returns {documents:[{path,original,source}]}.
 * The declaration must belong to the profile's local include graph; relative
 * script paths use the main profile directory. Managed context is read-only.
 * Remote sources and profile document aliases are rejected. Source reads
 * are bounded to 8 MiB; plans include unchanged profile snapshots as guards.
 * plan_script_source_copy adds {expected_script_path,expected_sha256,
 * original_content,content,destination} to the source binding and returns
 * {documents:[{path,original,source}],creations:[{path,source}]}.
 * Copies remote/local/inline text into a new absolute local path and rewrites
 * the bound declaration while preserving its type, parameters and annotations.
 * Managed declarations and existing destinations (including symlinks) are rejected.
 * The host creates exclusively and rolls back new files along with declarations.
 * validate_script_source_syntax {content} compiles JavaScript without execution.
 * Script source commands never write files; hosts publish and reload atomically.
 * They may contain private source text and must not be logged.
 * Section unlink commands: plan_cached_profile_unlink
 * {path,cache_dir,installed_dir?,section:{name,arg?},expected_binding?} returns
 * a complete opaque plan with document:{path,original,source}, root identity,
 * namespace binding and dependency guards. It reads bound local/cached sources
 * without fetching, writing or applying module overrides to the local document.
 * Annotated include sites currently fail explicitly; declaration annotations stay.
 * verify_cached_profile_unlink {plan,published_identity?} returns {valid,binding}.
 * Omit identity before publication; after an atomic replacement supply [dev,ino].
 * verify_cached_profile_unlink_publication {plan,published_identity:[dev,ino]}
 * verifies again after runtime reload, allowing a new cache generation only when
 * cached bodies remain identical. Removed old dependencies remain guarded.
 * Missing/reclaimed old dependencies reject verification. Hosts own atomic file
 * replacement, guarded rollback and runtime restoration. Plans contain private
 * configuration text and must not be logged or persisted as UI preferences.
 * prepare_cached_profile_section_unlink uses the same path/cache/section input
 * and returns
 * {kind:"inline",inline:plan} or {kind:"graph",graph:preparation}.
 * Only conditional includes select the graph; ordinary includes retain inline
 * materialization. Release graph preparations as described below.
 * prepare_cached_profile_section_graph uses the same path/cache/section input
 * and returns {id,document,creations:[{path,source}],source_documents,root_fingerprint}.
 * It preserves conditional include graphs without evaluating conditions.
 * Core retains the private preparation (at most 8); the host must call
 * release_cached_profile_section_graph {id} after success, failure or cancellation.
 * Independent copies use prepare_cached_profile_graph_copy
 * {path,target,cache_dir,installed_dir?,expected_binding?,sections?}, returning
 * {id,document:{path,source},creations:[{path,source}]} without writing files.
 * Core retains at most 8 private copy preparations. The host creates children
 * before the new root, then verifies every creation identity with
 * verify_cached_profile_graph_copy {id,published?,restored?}.
 * Omit both for original verification; restored=[] requires all creations absent.
 * Results are {valid,binding}; published uses the new root binding.
 * release_cached_profile_graph_copy {id} releases without deleting files.
 * Copies do not replace the original or support runtime/cache handoff.
 * sections defaults to []; supplied sections remain synchronized with the
 * original. At least one independent include section is required for a graph.
 * verify_cached_profile_section_graph {id,published?,restored?,cache_handoff?}
 * checks original sources when no identities are supplied; otherwise supply
 * [{path,identity:[dev,ino]}] for all changed files (published) or the restored
 * root (restored). Published/restored phases return {valid,binding}.
 * cache_handoff=true requires published identities and allows only equivalent
 * relevant cache bytes. These checks do not prove the active runtime revision.
 * No graph command writes, removes, reloads or rolls back files. Host-owned
 * guarded batch publication and runtime restoration remain required.
 * Other source commands do not access files; file commands and import planning read
 * local paths. No runtime is started and no network requests are made.
 * Returns {ok,result,error}.
 * Release the returned string with spike_string_free.
 */
char *spike_profile_editor_request(const char *request_json);

/* All returned strings are owned by the caller and must be freed below. */
char *spike_runtime_wait_ready(SpikeRuntime *runtime);
char *spike_runtime_wait_ready_timeout(SpikeRuntime *runtime, uint64_t timeout_ms);
/* read_remote_script_source {request:{path,source_path,line,expected_raw_line}}
 * is a local runtime editor command returning {path,content,sha256,read_only:true,
 * kind:"remote"}. Uses active Core routing and the scripts cache, with bounded
 * fetches and profile snapshot checks before/after loading; never writes cache
 * or profile files. Source text must not be logged or exposed through Control API.
 */
/* script_editor_evaluate {request:{script_text,mock_type,mock_json,timeout,
 * argument?,declaration?,name?}} runs a draft with trigger=editor using the active
 * runtime's dependencies. Source <=256 KiB, mock JSON <=256 KiB; timeout 0.1..30s.
 * mock_json is an object with request/response/domain/event/cronexp/intent/input.
 * Optional declaration supplies body-mode flags without reading script files.
 * Returns {ok,result,result_json,error,logs,logs_truncated,duration_ms} inside the
 * standard envelope. Console output is per invocation, not published globally;
 * limited to 128 messages/64 KiB total/4 KiB each. Does not save the source.
 * Executed scripts retain normal host APIs and their side effects.
 */
/* mitm_state returns loaded snapshot options, host lists and live activation.
 * ca_certificate_base64 contains public DER only; no private archive/password.
 * revision/profile identify the snapshot, including module/include overlays. */
/* reload {expected_profile?} and switch_profile {name,expected_profile?} check
 * the expected active path while holding the reload lock. Omission preserves
 * existing behavior. A mismatch fails without changing the runtime snapshot. */
/* Unix-only private editor tasks:
 * start_editor_protocol_test {request:{path,expected_binding?,expected_revision,
 * definition,named_tunnel_draft?,named_tunnel_copy_origin?,keystore_draft?,timeout_ms}} tests an
 * unsaved ProxyDefinition using a Core-owned
 * temporary namespace. timeout_ms is required, 1..60000, and covers preparation
 * plus probing; retirement has a separate bounded grace period. Makes real
 * network requests without saving the draft or changing active policy selection.
 * named_tunnel_draft is the existing BoundNamedTunnelProxyDraft shape. Its node
 * definition must match definition, and its binding must match the owning runtime's
 * cache-only source namespace. Core applies WireGuard/Tailscale edits in memory;
 * installed module directories are fixed by the runtime. The serialized dependency
 * drafts together are limited to 4 MiB. Shared-reference acknowledgement is not required for
 * private testing; saving still uses the original publication confirmation rules.
 * named_tunnel_copy_origin optionally identifies the original WireGuard section
 * for an independent duplicate. It requires a dependency draft with a matching
 * duplicate mutation. Core validates the original node and reconstructs the seed
 * from bound sources; the client cannot provide replacement seed text.
 * keystore_draft is {expected_binding,sources:[{path,original,mutations}],steps?}.
 * Mutations use the structured Keystore editor shape (operation add/update/
 * duplicate/delete) and apply sequentially against original text. At most 128
 * sources and 256 total mutations/steps; only bound, editable local sources qualify.
 * Optional steps follow all per-source mutations, in order: {kind:mutation,path,
 * mutation} or {kind:rename,path,line,expected_raw_line,name}. A rename updates
 * writable local references and rejects broken read-only references. Empty sources
 * are permitted with nonempty steps. All row anchors use the preceding draft state.
 * Core composes Keystore and named tunnel edits without writes and rebinds
 * physical row anchors when node/tunnel edits shift lines in the same file.
 * editor_protocol_test {id}, cancel_editor_protocol_test {id}, and
 * retry_editor_test_cleanup {id} return {id,status,result,error} in the standard
 * envelope. Status is running/cancelling/succeeded/failed/cancelled/
 * cleanup_required/retiring. Cleanup retry never publishes an old result.
 * At most two sessions including pending cleanup; no queue. Source and draft
 * credentials are private input and must not be logged or exposed via Control API.
 */
/*
 * Private Tailscale editor authorization commands (Unix only):
 * create_editor_authorization_owner {} returns {owner}; at most 32 open owners.
 * close_editor_authorization_owner {owner} returns safe task summaries, immediately
 * withdraws URLs, cancels owned tasks, and permanently rejects late starts.
 * start_editor_tailscale_authorization {request:{owner,path,source_path,
 * expected_binding?,expected_revision,definition,named_tunnel_draft?,
 * named_tunnel_copy_origin?,named_tunnel_copy_graph?,keystore_draft?}} returns {id,status}.
 * Dependencies use the same shapes as editor protocol tests. Core requires an
 * interactive-login Tailscale draft and related writable local node/tunnel sources;
 * managed, remote, module, installed and cache sources cannot authorize.
 * editor_tailscale_authorization {owner,id} returns {id,status,auth_url}; auth_url
 * is null except while waiting_for_user, which may also have no URL when awaiting
 * machine approval. Only this private query can return the validated HTTPS URL.
 * Never log or forward it to Control API, IPC clients, task history or snapshots.
 * cancel_editor_tailscale_authorization {owner,id} and
 * retry_editor_authorization_cleanup {owner,id} return safe {id,status} summaries.
 * Query, cancel and cleanup require the task's original owner. Retry only retires
 * resources; it does not restart authorization or publish an identity.
 * Status is starting/waiting_for_user/authorizing/authorized/cancelling/retiring/
 * cancelled/expired/failed/cleanup_required/saved/saved_cleanup_required.
 * Two concurrent tasks, 32 records, one writer per configuration/tunnel, no queue,
 * five-minute absolute lifetime including preparation and unpublished identity.
 * Admission remains held through cleanup. Source/network changes invalidate
 * unpublished identities; saved outcomes cannot be cancelled or rolled back.
 * Private editor_tailscale_save {request:{operation,...}} retains Core ownership.
 * Graph copies use prepare_copy_preview {owner,id,node,keystore?,
 * acknowledge_shared_references} returning {id,plan}; node is the bound tunnel
 * draft, and plan uses the existing documents/creations/fingerprints copy shape.
 * prepare_copy_files
 * {owner,id,preview_id,creations,candidates,restores} pins staged files, prepares
 * the journal and checkpoints the complete batch, returning {id,receipt_id}.
 * This preparation is single-use; uncertain outcomes require original task
 * reconciliation/cleanup, not replay. begin_copy_files
 * {owner,id,preview_id,publication_id,receipt_id} returns {token}; subsequent
 * registration/runtime/commit commands are shared with ordinary saves.
 * After the existing preview/sealing/publication/production/exchange stages,
 * commit_inactive_save requires {owner,id,preview_id,publication_id,token,intent}.
 * It returns {id:intent} only after Core commits a verified inactive SaveOnly plan.
 * Active profile/revision/stores are unchanged; current-profile commits reject.
 * A lost response or error is not proof that no commit occurred. Query the original
 * task: saved confirms complete retirement, saved_cleanup_required preserves the
 * save and requires cleanup retry. Never restore files after an uncertain commit.
 * Authorized alone does not save or activate a profile. Current-profile activation,
 * crash recovery and native login UI remain unfinished; opening an editor must
 * not start login. These commands have no public Control API/CLI counterpart.
 */
/* Private host wake command: resume_resource_schedulers returns {} and wakes
 * resource schedule waiters to recheck elapsed wall time. It does not force a
 * download, reset a retry backoff, reload the profile, or alter resource settings. */
/* test_policies {policy_names:[1..16 names],url} runs transient HTTP/HTTPS
 * probes using the existing policy tester. The result is an array of
 * ControlGroupTestResult records (member,ok,latency_ms,error,...), in request
 * order. No profile settings or permanent test URL is changed. */
/* wait_refresh {after?:{connections,http_capture},timeout_ms} long-polls the
 * coalesced list-change announcements behind GET /spike/refresh/stream. It
 * answers {connections,http_capture} revisions at once when they differ from
 * after, otherwise with the next announcement, or null after timeout_ms
 * (capped at 60000). Use spike_runtime_request_async so no thread blocks. */
/* add_temporary_rule {rule} adds one validated rule line ahead of profile rules
 * and returns {id}. Temporary rules stay in memory across profile reloads and are
 * never written to the profile. */
char *spike_runtime_request(SpikeRuntime *runtime, const char *request_json);
/*
 * Non-blocking form of spike_runtime_request. `callback` runs exactly once
 * with the same envelope, which the callee frees with spike_string_free (it is
 * NULL only if allocation failed). It runs synchronously for a NULL runtime or
 * malformed request, otherwise on a runtime thread, or inside
 * spike_runtime_destroy if the runtime is destroyed first. It must return
 * promptly and must not call the blocking spike_runtime_* functions; post the
 * result to the host's own queue instead. `context` must stay valid on any
 * thread until the callback runs. A NULL callback discards the request.
 */
typedef void (*SpikeRequestCallback)(void *context, char *response);
void spike_runtime_request_async(SpikeRuntime *runtime,
                                 const char *request_json,
                                 SpikeRequestCallback callback,
                                 void *context);
/* Module runtime commands: modules, module_source {file,profile_path},
 * installed_module_source {name,profile_path}, module_update_tasks,
 * start_module_update {request:{id,task_namespace,changes}}, module_update {id}.
 * Installed source changes use {source:"installed",name,profile_path,content,
 * expected_source_path,expected_sha256}; catalog URL/state/arguments stay intact.
 * Changes use the Control API module contract. Core owns execution and rollback.
 * Accepted tasks outlive client requests; IDs and namespaces must be reconciled
 * after reconnect rather than silently replayed. */
char *spike_runtime_next_event(SpikeRuntime *runtime, uint64_t timeout_ms);

void spike_runtime_shutdown(SpikeRuntime *runtime);
void spike_runtime_force_shutdown(SpikeRuntime *runtime);
void spike_runtime_destroy(SpikeRuntime *runtime);
/*
 * Installs (or clears, with NULL) the lookup macOS process matching uses for
 * client sockets Core may not inspect, such as those of root daemons. Core
 * calls it from worker threads once per lookup batch with `count` queries:
 * the transport (non-zero for UDP) and the flow's source address, the first
 * `address_length` (4 or 16) bytes of `address` in network order, and a
 * host-order port. Fill `pids[i]` with the owning pid, 0 when no socket
 * matches, or a negative value when it cannot answer; return a negative value
 * when it cannot answer at all. Answer promptly: routing waits at most 100 ms.
 */
typedef struct SpikeSocketOwnerQuery {
    uint8_t udp;
    uint8_t address_length;
    uint16_t port;
    uint8_t address[16];
} SpikeSocketOwnerQuery;
typedef int32_t (*SpikeSocketOwnerLookup)(const SpikeSocketOwnerQuery *queries,
                                          uint32_t count, int32_t *pids);
void spike_set_socket_owner_lookup(SpikeSocketOwnerLookup lookup);

void spike_string_free(char *value);

#ifdef __cplusplus
}
#endif

#endif
