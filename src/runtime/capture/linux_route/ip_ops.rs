use super::*;
use std::process::{Command, Output, Stdio};

pub(super) struct IpRouteOps;

impl RouteOps for IpRouteOps {
    fn check_available(
        &self,
        desired: &[ManagedObject],
        currently_owned: &[ManagedObject],
    ) -> Result<()> {
        let route_tables = desired
            .iter()
            .filter_map(|object| match object {
                ManagedObject::Route { family, table, .. } => Some((*family, *table)),
                ManagedObject::Rule { .. } | ManagedObject::UidRule { .. } => None,
            })
            .collect::<BTreeSet<_>>();
        for (family, table) in route_tables {
            for route in list_routes(family, table)? {
                ensure!(
                    currently_owned.iter().any(|object| route.matches(object)),
                    "{} route table {table} contains a non-Spike route; choose another --tun-route-table",
                    family.ip_flag()
                );
            }
        }
        let priorities = desired
            .iter()
            .filter_map(|object| match object {
                ManagedObject::Rule {
                    family, priority, ..
                }
                | ManagedObject::UidRule {
                    family, priority, ..
                } => Some((*family, *priority)),
                ManagedObject::Route { .. } => None,
            })
            .collect::<BTreeSet<_>>();
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            for rule in list_rules(family)? {
                if priorities.contains(&(family, rule.priority)) {
                    ensure!(
                        currently_owned.iter().any(|object| rule.matches(object)),
                        "{} policy rule priority {} is occupied; choose another --tun-route-priority",
                        family.ip_flag(),
                        rule.priority
                    );
                }
            }
        }
        Ok(())
    }

    fn add(&self, object: &ManagedObject) -> Result<()> {
        if object_exists(object)? {
            return Ok(());
        }
        let arguments = add_arguments(object);
        run_ip(&arguments).with_context(|| format!("add managed {}", display_object(object)))?;
        Ok(())
    }

    fn delete(&self, object: &ManagedObject) -> Result<()> {
        for _ in 0..MAX_DELETE_ATTEMPTS {
            if !object_exists(object)? {
                return Ok(());
            }
            let arguments = delete_arguments(object);
            run_ip(&arguments)
                .with_context(|| format!("delete managed {}", display_object(object)))?;
        }
        bail!(
            "managed {} still exists after {MAX_DELETE_ATTEMPTS} delete attempts",
            display_object(object)
        )
    }

    fn add_all(&self, objects: &[ManagedObject]) -> Result<()> {
        let existing = existing_managed_objects(objects)?;
        let missing = objects
            .iter()
            .filter(|object| !existing.contains(*object))
            .cloned()
            .collect::<Vec<_>>();
        run_ip_batch(&missing, add_arguments, "add")
    }

    fn delete_all(&self, objects: &[ManagedObject]) -> Result<()> {
        for _ in 0..MAX_DELETE_ATTEMPTS {
            let existing = existing_managed_objects(objects)?;
            if existing.is_empty() {
                return Ok(());
            }
            let existing = objects
                .iter()
                .rev()
                .filter(|object| existing.contains(*object))
                .cloned()
                .collect::<Vec<_>>();
            run_ip_batch(&existing, delete_arguments, "delete")?;
        }
        let remaining = existing_managed_objects(objects)?;
        bail!(
            "{} managed route objects still exist after {MAX_DELETE_ATTEMPTS} delete attempts",
            remaining.len()
        )
    }
}

pub(super) fn existing_managed_objects(
    objects: &[ManagedObject],
) -> Result<BTreeSet<ManagedObject>> {
    let route_tables = objects
        .iter()
        .filter_map(|object| match object {
            ManagedObject::Route { family, table, .. } => Some((*family, *table)),
            ManagedObject::Rule { .. } | ManagedObject::UidRule { .. } => None,
        })
        .collect::<BTreeSet<_>>();
    let mut routes = Vec::new();
    for (family, table) in route_tables {
        routes.extend(list_routes(family, table)?);
    }
    let rule_families = objects
        .iter()
        .filter_map(|object| match object {
            ManagedObject::Rule { family, .. } | ManagedObject::UidRule { family, .. } => {
                Some(*family)
            }
            ManagedObject::Route { .. } => None,
        })
        .collect::<BTreeSet<_>>();
    let mut rules = Vec::new();
    for family in rule_families {
        rules.extend(list_rules(family)?);
    }
    Ok(objects
        .iter()
        .filter(|object| {
            routes.iter().any(|route| route.matches(object))
                || rules.iter().any(|rule| rule.matches(object))
        })
        .cloned()
        .collect())
}

pub(super) fn object_exists(object: &ManagedObject) -> Result<bool> {
    match object {
        ManagedObject::Route { family, table, .. } => Ok(list_routes(*family, *table)?
            .iter()
            .any(|route| route.matches(object))),
        ManagedObject::Rule { family, .. } | ManagedObject::UidRule { family, .. } => {
            Ok(list_rules(*family)?.iter().any(|rule| rule.matches(object)))
        }
    }
}

pub(super) fn add_arguments(object: &ManagedObject) -> Vec<String> {
    match object {
        ManagedObject::Route {
            family,
            table,
            destination,
            interface,
            protocol,
        } => vec![
            family.ip_flag().into(),
            "route".into(),
            "add".into(),
            "table".into(),
            table.to_string(),
            route_destination(destination).into(),
            "dev".into(),
            interface.clone(),
            "proto".into(),
            protocol.to_string(),
        ],
        ManagedObject::Rule {
            family,
            priority,
            source,
            destination,
            incoming_interface,
            lookup,
            protocol,
        } => {
            let mut arguments = vec![
                family.ip_flag().into(),
                "rule".into(),
                "add".into(),
                "priority".into(),
                priority.to_string(),
            ];
            if let Some(source) = source {
                arguments.extend(["from".into(), source.clone()]);
            }
            if let Some(interface) = incoming_interface {
                arguments.extend(["iif".into(), interface.clone()]);
            }
            arguments.extend([
                "to".into(),
                destination.clone(),
                "lookup".into(),
                lookup.to_string(),
                "protocol".into(),
                protocol.to_string(),
            ]);
            arguments
        }
        ManagedObject::UidRule {
            family,
            priority,
            uid_start,
            uid_end,
            incoming_interface,
            lookup,
            protocol,
        } => {
            let mut arguments = vec![
                family.ip_flag().into(),
                "rule".into(),
                "add".into(),
                "priority".into(),
                priority.to_string(),
            ];
            if let Some(interface) = incoming_interface {
                arguments.extend(["iif".into(), interface.clone()]);
            }
            arguments.extend([
                "uidrange".into(),
                format!("{uid_start}-{uid_end}"),
                "lookup".into(),
                lookup.to_string(),
                "protocol".into(),
                protocol.to_string(),
            ]);
            arguments
        }
    }
}

pub(super) fn delete_arguments(object: &ManagedObject) -> Vec<String> {
    let mut arguments = add_arguments(object);
    if let Some(operation) = arguments.get_mut(2) {
        *operation = "del".into();
    }
    arguments
}

pub(super) fn route_destination(destination: &str) -> &str {
    if matches!(destination, "0.0.0.0/0" | "::/0") {
        "default"
    } else {
        destination
    }
}

pub(super) fn display_object(object: &ManagedObject) -> String {
    match object {
        ManagedObject::Route {
            family,
            table,
            destination,
            interface,
            protocol,
        } => format!(
            "{} route table {table} {destination} dev {interface} protocol {protocol}",
            family.ip_flag()
        ),
        ManagedObject::Rule {
            family,
            priority,
            source,
            destination,
            incoming_interface,
            lookup,
            protocol,
        } => {
            format!(
                "{} rule priority {priority} from {} iif {} to {destination} lookup {lookup} protocol {protocol}",
                family.ip_flag(),
                source.as_deref().unwrap_or("all"),
                incoming_interface.as_deref().unwrap_or("any")
            )
        }
        ManagedObject::UidRule {
            family,
            priority,
            uid_start,
            uid_end,
            incoming_interface,
            lookup,
            protocol,
        } => format!(
            "{} rule priority {priority} iif {} uidrange {uid_start}-{uid_end} lookup {lookup} protocol {protocol}",
            family.ip_flag(),
            incoming_interface.as_deref().unwrap_or("any")
        ),
    }
}

pub(super) fn run_ip(arguments: &[String]) -> Result<Output> {
    let output = invoke_ip(arguments)?;
    ensure!(
        output.status.success(),
        "ip {} failed ({}): stdout={} stderr={}",
        arguments.join(" "),
        output.status,
        bounded_output(&output.stdout),
        bounded_output(&output.stderr)
    );
    Ok(output)
}

pub(super) fn invoke_ip(arguments: &[String]) -> Result<Output> {
    Command::new("ip")
        .env("LC_ALL", "C")
        .args(arguments)
        .output()
        .with_context(|| format!("run ip {} (install iproute2)", arguments.join(" ")))
}

pub(super) fn run_ip_json(arguments: &[String]) -> Result<Vec<serde_json::Value>> {
    let output = run_ip(arguments)?;
    serde_json::from_slice(&output.stdout)
        .with_context(|| format!("parse ip {} JSON", arguments.join(" ")))
}

pub(super) fn run_ip_batch(
    objects: &[ManagedObject],
    build_arguments: fn(&ManagedObject) -> Vec<String>,
    operation: &str,
) -> Result<()> {
    if objects.is_empty() {
        return Ok(());
    }

    let mut start = 0;
    while start < objects.len() {
        let family = objects[start].family();
        let end = objects[start..]
            .iter()
            .position(|object| object.family() != family)
            .map_or(objects.len(), |offset| start + offset);
        run_ip_family_batch(family, &objects[start..end], build_arguments, operation)?;
        start = end;
    }
    Ok(())
}

pub(super) fn run_ip_family_batch(
    family: AddressFamily,
    objects: &[ManagedObject],
    build_arguments: fn(&ManagedObject) -> Vec<String>,
    operation: &str,
) -> Result<()> {
    let mut script = String::new();
    for object in objects {
        let arguments = build_arguments(object);
        ensure!(
            arguments.first().map(String::as_str) == Some(family.ip_flag()),
            "ip batch contains mixed address families"
        );
        let line = arguments
            .into_iter()
            .skip(1)
            .map(|argument| quote_ip_batch_argument(&argument))
            .collect::<Result<Vec<_>>>()?
            .join(" ");
        script.push_str(&line);
        script.push('\n');
    }
    let mut child = Command::new("ip")
        .env("LC_ALL", "C")
        .args([family.ip_flag(), "-force", "-batch", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("run ip batch {operation} (install iproute2)"))?;
    child
        .stdin
        .take()
        .context("ip batch stdin is unavailable")?
        .write_all(script.as_bytes())
        .with_context(|| format!("write ip batch {operation}"))?;
    let output = child
        .wait_with_output()
        .with_context(|| format!("wait for ip batch {operation}"))?;
    ensure!(
        output.status.success(),
        "ip batch {operation} failed ({}): stdout={} stderr={}",
        output.status,
        bounded_output(&output.stdout),
        bounded_output(&output.stderr)
    );
    Ok(())
}

pub(super) fn quote_ip_batch_argument(argument: &str) -> Result<String> {
    ensure!(
        !argument.contains(['\n', '\r', '\0']),
        "ip batch argument contains a line delimiter"
    );
    Ok(format!(
        "\"{}\"",
        argument.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

pub(super) fn list_route_table_json(arguments: &[String]) -> Result<Vec<serde_json::Value>> {
    let output = invoke_ip(arguments)?;
    if !output.status.success()
        && output.status.code() == Some(2)
        && bounded_output(&output.stderr).contains("FIB table does not exist")
    {
        return Ok(Vec::new());
    }
    ensure!(
        output.status.success(),
        "ip {} failed ({}): stdout={} stderr={}",
        arguments.join(" "),
        output.status,
        bounded_output(&output.stdout),
        bounded_output(&output.stderr)
    );
    serde_json::from_slice(&output.stdout)
        .with_context(|| format!("parse ip {} JSON", arguments.join(" ")))
}

pub(super) fn bounded_output(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(4096)])
        .trim()
        .to_string()
}

#[derive(Debug)]
pub(super) struct KernelRoute {
    family: AddressFamily,
    table: u32,
    destination: String,
    interface: Option<String>,
    protocol: Option<u32>,
}

impl KernelRoute {
    pub(super) fn matches(&self, object: &ManagedObject) -> bool {
        matches!(
            object,
            ManagedObject::Route {
                family,
                table,
                destination,
                interface,
                protocol,
            } if self.family == *family
                && self.table == *table
                && self.destination == *destination
                && self.interface.as_deref() == Some(interface)
                && self.protocol == Some(u32::from(*protocol))
        )
    }
}

pub(super) fn list_routes(family: AddressFamily, table: u32) -> Result<Vec<KernelRoute>> {
    let arguments = vec![
        "-json".into(),
        family.ip_flag().into(),
        "route".into(),
        "show".into(),
        "table".into(),
        table.to_string(),
    ];
    let values = list_route_table_json(&arguments)?;
    Ok(values
        .into_iter()
        .map(|value| KernelRoute {
            family,
            table,
            destination: match value.get("dst").and_then(serde_json::Value::as_str) {
                Some("default") | None => family.default_prefix().into(),
                Some(destination) => destination.into(),
            },
            interface: value
                .get("dev")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            protocol: numeric_value(value.get("protocol")),
        })
        .collect())
}

#[derive(Debug)]
pub(super) struct KernelRule {
    family: AddressFamily,
    priority: u32,
    source: String,
    destination: String,
    incoming_interface: Option<String>,
    uid_start: Option<u32>,
    uid_end: Option<u32>,
    lookup: Option<u32>,
    protocol: Option<u32>,
}

impl KernelRule {
    pub(super) fn matches(&self, object: &ManagedObject) -> bool {
        match object {
            ManagedObject::Rule {
                family,
                priority,
                source,
                destination,
                incoming_interface,
                lookup,
                protocol,
            } => {
                self.family == *family
                    && self.priority == *priority
                    && self.source == source.as_deref().unwrap_or(family.default_prefix())
                    && self.destination == *destination
                    && self.incoming_interface.as_deref() == incoming_interface.as_deref()
                    && self.uid_start.is_none()
                    && self.uid_end.is_none()
                    && self.lookup == Some(*lookup)
                    && self.protocol == Some(u32::from(*protocol))
            }
            ManagedObject::UidRule {
                family,
                priority,
                uid_start,
                uid_end,
                incoming_interface,
                lookup,
                protocol,
            } => {
                self.family == *family
                    && self.priority == *priority
                    && self.source == family.default_prefix()
                    && self.destination == family.default_prefix()
                    && self.incoming_interface.as_deref() == incoming_interface.as_deref()
                    && self.uid_start == Some(*uid_start)
                    && self.uid_end == Some(*uid_end)
                    && self.lookup == Some(*lookup)
                    && self.protocol == Some(u32::from(*protocol))
            }
            ManagedObject::Route { .. } => false,
        }
    }
}

pub(super) fn list_rules(family: AddressFamily) -> Result<Vec<KernelRule>> {
    let arguments = vec![
        "-json".into(),
        family.ip_flag().into(),
        "rule".into(),
        "show".into(),
    ];
    let values = run_ip_json(&arguments)?;
    Ok(values
        .into_iter()
        .filter_map(|value| {
            Some(KernelRule {
                family,
                priority: numeric_value(value.get("priority"))?,
                source: rule_prefix(family, &value, "src", "srclen"),
                destination: rule_destination(family, &value),
                incoming_interface: value
                    .get("iif")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string),
                uid_start: numeric_value(value.get("uid_start")),
                uid_end: numeric_value(value.get("uid_end")),
                lookup: table_value(value.get("table")),
                protocol: numeric_value(value.get("protocol")),
            })
        })
        .collect())
}

pub(super) fn rule_destination(family: AddressFamily, value: &serde_json::Value) -> String {
    rule_prefix(family, value, "dst", "dstlen")
}

pub(super) fn rule_prefix(
    family: AddressFamily,
    value: &serde_json::Value,
    address_key: &str,
    length_key: &str,
) -> String {
    let Some(address) = value.get(address_key).and_then(serde_json::Value::as_str) else {
        return family.default_prefix().into();
    };
    if address == "all" {
        return family.default_prefix().into();
    }
    if address.contains('/') {
        return address.into();
    }
    let prefix = numeric_value(value.get(length_key)).unwrap_or(match family {
        AddressFamily::Ipv4 => 32,
        AddressFamily::Ipv6 => 128,
    });
    format!("{address}/{prefix}")
}

pub(super) fn numeric_value(value: Option<&serde_json::Value>) -> Option<u32> {
    value.and_then(|value| match value {
        serde_json::Value::Number(number) => {
            number.as_u64().and_then(|value| value.try_into().ok())
        }
        serde_json::Value::String(value) => value.parse().ok(),
        _ => None,
    })
}

pub(super) fn table_value(value: Option<&serde_json::Value>) -> Option<u32> {
    match value? {
        serde_json::Value::Number(number) => number.as_u64()?.try_into().ok(),
        serde_json::Value::String(value) if value == "main" => Some(MAIN_ROUTE_TABLE),
        serde_json::Value::String(value) if value == "local" => Some(255),
        serde_json::Value::String(value) if value == "default" => Some(253),
        serde_json::Value::String(value) => value.parse().ok(),
        _ => None,
    }
}
