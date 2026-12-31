use super::{
    Backend, LEGACY_SOURCE_LABEL, LEGACY_SOURCES, V001_SIGNATURE, V004_SIGNATURE,
    V004_SOURCE_LABEL, V005_SIGNATURE, V005_SOURCE_LABEL, V008_SIGNATURE, V008_SOURCE_LABEL,
    V009_COMPAT_SIGNATURE, V009_SIGNATURE, V009_SOURCE_LABEL, format, legacy_source, migration_for,
    migration_for_state, mysql_pending_signature, pending_migration, pending_source_signature,
    supported, v007,
};

#[test]
fn all_supported_legacy_aliases_use_the_same_migration() {
    for (_, signature) in LEGACY_SOURCES {
        assert_eq!(legacy_source(signature), Some(LEGACY_SOURCE_LABEL));
        assert!(migration_for(signature).is_some());
    }
}

#[test]
fn v007_changed_tables_keep_legacy_validation_metadata() {
    for table in [
        "clients",
        "account_routes",
        "native_routes",
        "ingress_security_groups",
        "ingress_security_bindings",
    ] {
        assert!(v007::changed_table(table));
        assert!(v007::legacy_definition(table).is_some());
    }
    assert!(v007::changed_table("ingress_security_client_bindings"));
    assert!(v007::legacy_definition("ingress_security_client_bindings").is_none());
    assert!(!v007::changed_table("accounts"));
}

#[test]
fn unknown_database_signature_is_rejected() {
    assert_eq!(legacy_source("unknown-format"), None);
    assert!(!supported(Backend::Sqlite, V001_SIGNATURE, 0));
    assert!(!supported(Backend::Postgres, V001_SIGNATURE, 0));
}

#[test]
fn current_format_is_not_an_upgrade_source() {
    assert_eq!(legacy_source(format::cold_signature()), None);
    for backend in [Backend::Sqlite, Backend::Postgres, Backend::Mysql] {
        assert!(!supported(backend, format::cold_signature(), 1));
        assert!(!supported(backend, format::cold_signature(), 0));
    }
}

#[test]
fn mysql_pending_state_resumes_the_same_migration() {
    let pending = mysql_pending_signature(V001_SIGNATURE);
    let plan = migration_for_state(Backend::Mysql, &pending, 0)
        .expect("MySQL 待续升状态必须绑定已登记迁移计划");
    assert_eq!(plan.label, LEGACY_SOURCE_LABEL);
    assert!(matches!(plan.step, super::MigrationStep::LegacyToCurrent));
    assert_eq!(pending_source_signature(&pending), Some(V001_SIGNATURE));
    assert!(migration_for_state(Backend::Sqlite, &pending, 0).is_none());
}

#[test]
fn mysql_pending_state_requires_the_original_source_plan() {
    let pending = mysql_pending_signature(V001_SIGNATURE);
    assert_eq!(
        pending_migration(&pending).map(|plan| plan.label),
        Some(LEGACY_SOURCE_LABEL)
    );
}

#[test]
fn v004_source_uses_lightweight_migration() {
    assert_eq!(legacy_source(V004_SIGNATURE), Some(V004_SOURCE_LABEL));
    let plan = migration_for(V004_SIGNATURE).expect("v0.0.4 必须登记迁移计划");
    assert!(matches!(plan.step, super::MigrationStep::V004ToCurrent));
    let pending = mysql_pending_signature(V004_SIGNATURE);
    assert_eq!(pending_source_signature(&pending), Some(V004_SIGNATURE));
    assert!(matches!(
        migration_for_state(Backend::Mysql, &pending, 0)
            .expect("v0.0.4 MySQL 断点必须可恢复")
            .step,
        super::MigrationStep::V004ToCurrent
    ));
}

#[test]
fn v005_source_rotates_signature_without_schema_changes() {
    assert_eq!(legacy_source(V005_SIGNATURE), Some(V005_SOURCE_LABEL));
    let plan = migration_for(V005_SIGNATURE).expect("v0.0.5 必须登记迁移计划");
    assert!(matches!(plan.step, super::MigrationStep::V005ToCurrent));
    assert_ne!(format::cold_signature(), V005_SIGNATURE);
    assert!(supported(Backend::Sqlite, V005_SIGNATURE, 1));
    assert!(!supported(Backend::Sqlite, format::cold_signature(), 1));
}

#[test]
fn v008_source_uses_transactional_signature_migration() {
    assert_eq!(legacy_source(V008_SIGNATURE), Some(V008_SOURCE_LABEL));
    let plan = migration_for(V008_SIGNATURE).expect("v0.0.8 必须登记迁移计划");
    assert!(matches!(plan.step, super::MigrationStep::V008ToCurrent));
    assert!(supported(Backend::Sqlite, V008_SIGNATURE, 1));
    assert!(supported(Backend::Postgres, V008_SIGNATURE, 1));
    assert!(supported(Backend::Mysql, V008_SIGNATURE, 1));
    assert_ne!(format::cold_signature(), V008_SIGNATURE);
}

#[test]
fn v009_source_installs_security_order_index_before_signature_rotation() {
    for signature in [V009_SIGNATURE, V009_COMPAT_SIGNATURE] {
        assert_eq!(legacy_source(signature), Some(V009_SOURCE_LABEL));
        let plan = migration_for(signature).expect("v0.0.9 必须登记迁移计划");
        assert!(matches!(plan.step, super::MigrationStep::V009ToCurrent));
        assert!(supported(Backend::Sqlite, signature, 1));
        assert!(supported(Backend::Postgres, signature, 1));
        assert!(supported(Backend::Mysql, signature, 1));
        assert_ne!(format::cold_signature(), signature);
        let pending = mysql_pending_signature(signature);
        assert_eq!(pending_source_signature(&pending), Some(signature));
        let resumed =
            migration_for_state(Backend::Mysql, &pending, 0).expect("v0.0.9 MySQL 断点必须可恢复");
        assert!(matches!(resumed.step, super::MigrationStep::V009ToCurrent));
    }
}
