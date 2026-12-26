//! S18-9 read-only presentation of Control1 NetworkManager observations.
//!
//! This is NOT a connection-state, portal, internet-reachability or native
//! mutation oracle. It never exposes a credential, BSSID, SSID, route or
//! action. Unknown/stale/foreign sources cannot become "connected".

pub const NETWORK_PROVIDER: &str = "networkmanager";
pub const NETWORK_RESOURCE: &str = "networkmanager:connections";
pub const NETWORK_CAPABILITY: &str = "networkmanager.connections.observe";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkSourceStatus {
    StaleOrFuture,
    Untrusted,
    CurrentNativeObservation,
}

impl NetworkSourceStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StaleOrFuture => "stale-or-future",
            Self::Untrusted => "untrusted",
            Self::CurrentNativeObservation => "current-native-observation-only",
        }
    }
}

/// Counts of visible NetworkManager objects, including unsaved profiles.
/// Neither count establishes connectivity or global inventory completeness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkInventoryCounts {
    pub active: u8,
    pub profiles: u8,
}

fn inventory(rows: &[(String, String)]) -> Option<NetworkInventoryCounts> {
    if rows.len() != 5 {
        return None;
    }
    // With exactly five rows, requiring every key also rules out duplicates.
    let get = |key| {
        rows.iter()
            .find(|row| row.0 == key)
            .map(|row| row.1.as_str())
    };
    let count = |key| {
        let value = get(key)?;
        let number = value.parse::<u8>().ok()?;
        (number <= 128 && number.to_string() == value).then_some(number)
    };
    linura_core::BootId::new(get("boot_id")?).ok()?;
    linura_core::SystemBusInstanceId::new(get("system_bus_id")?).ok()?;
    linura_core::NetworkManagerOwner::new(get("service_owner")?).ok()?;
    Some(NetworkInventoryCounts {
        active: count("active_count")?,
        profiles: count("saved_or_unsaved_profile_count")?,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadOnlyNetworkOverview {
    source: NetworkSourceStatus,
    counts: Option<NetworkInventoryCounts>,
}

impl ReadOnlyNetworkOverview {
    /// Match the *exact* Control1 provider/resource/capability tuple. Fresh,
    /// native API data is still only observation, never independent routing,
    /// DNS, portal, remote-administrator or physical-recovery proof.
    #[must_use]
    pub fn from_control1(observation: &linura_dbus::ObservationWire, now_unix_ms: u64) -> Self {
        let (
            provider,
            resource,
            capability,
            authority,
            freshness,
            observed,
            valid_for,
            sequence,
            attributes,
        ) = observation;
        let source = if provider != NETWORK_PROVIDER
            || resource != NETWORK_RESOURCE
            || capability != NETWORK_CAPABILITY
            || authority != "native-api"
        {
            NetworkSourceStatus::Untrusted
        } else if freshness == "stale" || freshness == "future" {
            NetworkSourceStatus::StaleOrFuture
        } else if freshness == "current" {
            if now_unix_ms == 0
                || *observed == 0
                || *sequence == 0
                || !(1..=60_000).contains(valid_for)
                || now_unix_ms
                    .checked_sub(*observed)
                    .is_none_or(|age| age > *valid_for)
            {
                NetworkSourceStatus::StaleOrFuture
            } else {
                NetworkSourceStatus::CurrentNativeObservation
            }
        } else {
            NetworkSourceStatus::Untrusted
        };
        let counts = if source == NetworkSourceStatus::CurrentNativeObservation {
            inventory(attributes)
        } else {
            None
        };
        Self { source, counts }
    }

    #[must_use]
    pub const fn counts(self) -> Option<NetworkInventoryCounts> {
        self.counts
    }

    #[must_use]
    pub const fn source(self) -> NetworkSourceStatus {
        self.source
    }

    #[must_use]
    pub const fn reachability(self) -> &'static str {
        "not-independently-proved"
    }

    #[must_use]
    pub const fn profile_mutation(self) -> &'static str {
        "disabled-unqualified"
    }

    #[must_use]
    pub const fn lifecycle_mutation(self) -> &'static str {
        "disabled-unqualified"
    }

    #[must_use]
    pub const fn portal_state(self) -> &'static str {
        "unknown-not-verified"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(authority: &str, freshness: &str) -> linura_dbus::ObservationWire {
        (
            NETWORK_PROVIDER.into(),
            NETWORK_RESOURCE.into(),
            NETWORK_CAPABILITY.into(),
            authority.into(),
            freshness.into(),
            900,
            200,
            1,
            vec![],
        )
    }

    fn report(authority: &str, freshness: &str) -> ReadOnlyNetworkOverview {
        ReadOnlyNetworkOverview::from_control1(&sample(authority, freshness), 1000)
    }

    #[test]
    fn counts_require_a_current_complete_canonical_projection() {
        let mut reply = sample("native-api", "current");
        let project = |row: &linura_dbus::ObservationWire| {
            ReadOnlyNetworkOverview::from_control1(row, 1000).counts()
        };
        assert_eq!(project(&reply), None);
        reply.8 = vec![
            ("active_count".into(), "0".into()),
            ("saved_or_unsaved_profile_count".into(), "128".into()),
            ("service_owner".into(), ":1.19".into()),
            (
                "system_bus_id".into(),
                "fedcba9876543210abcdef0123456789".into(),
            ),
            (
                "boot_id".into(),
                "abcd1234-1234-4567-89ab-0123456789ab".into(),
            ),
        ];
        assert_eq!(
            project(&reply),
            Some(NetworkInventoryCounts {
                active: 0,
                profiles: 128
            })
        );
        for (index, bad) in [
            (0, "00"),
            (1, "129"),
            (1, "-1"),
            (1, "+1"),
            (2, ":01.1"),
            (3, "unknown"),
            (4, ""),
        ] {
            let mut altered = reply.clone();
            altered.8[index].1 = bad.into();
            assert_eq!(project(&altered), None);
        }
        let mut duplicate = reply.clone();
        duplicate.8[1] = reply.8[0].clone();
        assert_eq!(project(&duplicate), None);
        let mut extra = reply.clone();
        extra.8.push(("foreign".into(), "0".into()));
        assert_eq!(project(&extra), None);
        reply.4 = "stale".into();
        assert_eq!(project(&reply), None);
        reply.4 = "current".into();
        reply.3 = "synthetic-test".into();
        assert_eq!(project(&reply), None);
    }

    #[test]
    fn current_label_cannot_override_invalid_lifetime_or_sequence() {
        let mut reply = sample("native-api", "current");
        assert_eq!(
            ReadOnlyNetworkOverview::from_control1(&reply, 1100).source(),
            NetworkSourceStatus::CurrentNativeObservation
        );
        for (observed, valid, sequence) in [
            (0, 1000, 1),
            (1001, 200, 1),
            (799, 200, 1),
            (900, 0, 1),
            (900, 60001, 1),
            (900, 200, 0),
            (u64::MAX, 1, 1),
        ] {
            (reply.5, reply.6, reply.7) = (observed, valid, sequence);
            assert_eq!(
                ReadOnlyNetworkOverview::from_control1(&reply, 1000).source(),
                NetworkSourceStatus::StaleOrFuture
            );
        }
    }

    #[test]
    fn current_native_observation_never_claims_reachability_or_execution() {
        let state = report("native-api", "current");
        assert_eq!(
            state.source(),
            NetworkSourceStatus::CurrentNativeObservation
        );
        assert_eq!(state.reachability(), "not-independently-proved");
        assert_eq!(state.profile_mutation(), "disabled-unqualified");
        assert_eq!(state.lifecycle_mutation(), "disabled-unqualified");
        assert_eq!(state.portal_state(), "unknown-not-verified");
    }

    #[test]
    fn malformed_stale_synthetic_and_substituted_sources_fail_closed() {
        assert_eq!(
            report("native-api", "stale").source(),
            NetworkSourceStatus::StaleOrFuture
        );
        assert_eq!(
            report("native-api", "future").source(),
            NetworkSourceStatus::StaleOrFuture
        );
        assert_eq!(
            report("synthetic-test", "current").source(),
            NetworkSourceStatus::Untrusted
        );
        assert_eq!(
            report("synthetic-test", "stale").source(),
            NetworkSourceStatus::Untrusted
        );
        assert_eq!(
            report("kernel", "current").source(),
            NetworkSourceStatus::Untrusted
        );
        assert_eq!(
            report("native-api", "CURRENT").source(),
            NetworkSourceStatus::Untrusted
        );
        for (provider, resource, capability) in [
            ("other", NETWORK_RESOURCE, NETWORK_CAPABILITY),
            (
                NETWORK_PROVIDER,
                "networkmanager:device:wlan0",
                NETWORK_CAPABILITY,
            ),
            (
                NETWORK_PROVIDER,
                NETWORK_RESOURCE,
                "networkmanager.connection.activate",
            ),
        ] {
            let mut reply = sample("native-api", "current");
            (reply.0, reply.1, reply.2) = (provider.into(), resource.into(), capability.into());
            assert_eq!(
                ReadOnlyNetworkOverview::from_control1(&reply, 1000).source(),
                NetworkSourceStatus::Untrusted
            );
        }
    }
}
