use std::fmt;

macro_rules! quantity {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(pub u64);

        impl $name {
            pub const ZERO: Self = Self(0);

            #[must_use]
            pub const fn new(value: u64) -> Self {
                Self(value)
            }

            #[must_use]
            pub const fn get(self) -> u64 {
                self.0
            }
        }

        impl From<u64> for $name {
            fn from(value: u64) -> Self {
                Self(value)
            }
        }
    };
}

quantity!(StorageBytes);
quantity!(BandwidthBps);
quantity!(PacketsPerSecond);
quantity!(CpuMillicores);
quantity!(GpuMilliDevices);
quantity!(RamBytes);
quantity!(VramBytes);
quantity!(Iops);
quantity!(MilliWatts);
quantity!(Processes);
quantity!(Connections);
quantity!(ConcurrencySlots);

/// A physical resource dimension tracked by the installation root.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ResourceKind {
    StorageBytes,
    IngressBps,
    EgressBps,
    PacketsPerSecond,
    CpuMillicores,
    GpuMilliDevices,
    RamBytes,
    VramBytes,
    Iops,
    MilliWatts,
    Processes,
    Connections,
    ConcurrencySlots,
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::StorageBytes => "storage bytes",
            Self::IngressBps => "ingress bytes/second",
            Self::EgressBps => "egress bytes/second",
            Self::PacketsPerSecond => "packets/second",
            Self::CpuMillicores => "CPU millicores",
            Self::GpuMilliDevices => "GPU milli-devices",
            Self::RamBytes => "RAM bytes",
            Self::VramBytes => "VRAM bytes",
            Self::Iops => "IOPS",
            Self::MilliWatts => "milliwatts",
            Self::Processes => "processes",
            Self::Connections => "connections",
            Self::ConcurrencySlots => "concurrency slots",
        })
    }
}

/// Simultaneous resource rates/occupancy reserved for a half-open time window.
///
/// CPU and GPU values are instantaneous shares: `1_000` CPU millicores is one
/// full core and `1_000` GPU milli-devices is one full device. Work-duration
/// accounting remains a separate evidence concern; this vector is for safe
/// admission and non-overcommit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResourceVector {
    pub storage: StorageBytes,
    pub ingress: BandwidthBps,
    pub egress: BandwidthBps,
    pub packet_rate: PacketsPerSecond,
    pub cpu: CpuMillicores,
    pub gpu: GpuMilliDevices,
    pub ram: RamBytes,
    pub vram: VramBytes,
    pub iops: Iops,
    pub power: MilliWatts,
    pub processes: Processes,
    pub connections: Connections,
    pub concurrency: ConcurrencySlots,
}

impl ResourceVector {
    pub const ZERO: Self = Self {
        storage: StorageBytes::ZERO,
        ingress: BandwidthBps::ZERO,
        egress: BandwidthBps::ZERO,
        packet_rate: PacketsPerSecond::ZERO,
        cpu: CpuMillicores::ZERO,
        gpu: GpuMilliDevices::ZERO,
        ram: RamBytes::ZERO,
        vram: VramBytes::ZERO,
        iops: Iops::ZERO,
        power: MilliWatts::ZERO,
        processes: Processes::ZERO,
        connections: Connections::ZERO,
        concurrency: ConcurrencySlots::ZERO,
    };

    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.storage.0 == 0
            && self.ingress.0 == 0
            && self.egress.0 == 0
            && self.packet_rate.0 == 0
            && self.cpu.0 == 0
            && self.gpu.0 == 0
            && self.ram.0 == 0
            && self.vram.0 == 0
            && self.iops.0 == 0
            && self.power.0 == 0
            && self.processes.0 == 0
            && self.connections.0 == 0
            && self.concurrency.0 == 0
    }

    pub(crate) fn get(self, kind: ResourceKind) -> u64 {
        match kind {
            ResourceKind::StorageBytes => self.storage.0,
            ResourceKind::IngressBps => self.ingress.0,
            ResourceKind::EgressBps => self.egress.0,
            ResourceKind::PacketsPerSecond => self.packet_rate.0,
            ResourceKind::CpuMillicores => self.cpu.0,
            ResourceKind::GpuMilliDevices => self.gpu.0,
            ResourceKind::RamBytes => self.ram.0,
            ResourceKind::VramBytes => self.vram.0,
            ResourceKind::Iops => self.iops.0,
            ResourceKind::MilliWatts => self.power.0,
            ResourceKind::Processes => self.processes.0,
            ResourceKind::Connections => self.connections.0,
            ResourceKind::ConcurrencySlots => self.concurrency.0,
        }
    }

    pub(crate) fn set(&mut self, kind: ResourceKind, value: u64) {
        match kind {
            ResourceKind::StorageBytes => self.storage.0 = value,
            ResourceKind::IngressBps => self.ingress.0 = value,
            ResourceKind::EgressBps => self.egress.0 = value,
            ResourceKind::PacketsPerSecond => self.packet_rate.0 = value,
            ResourceKind::CpuMillicores => self.cpu.0 = value,
            ResourceKind::GpuMilliDevices => self.gpu.0 = value,
            ResourceKind::RamBytes => self.ram.0 = value,
            ResourceKind::VramBytes => self.vram.0 = value,
            ResourceKind::Iops => self.iops.0 = value,
            ResourceKind::MilliWatts => self.power.0 = value,
            ResourceKind::Processes => self.processes.0 = value,
            ResourceKind::Connections => self.connections.0 = value,
            ResourceKind::ConcurrencySlots => self.concurrency.0 = value,
        }
    }

    pub(crate) fn checked_add(self, rhs: Self) -> Result<Self, ResourceKind> {
        let mut result = Self::ZERO;
        for kind in ResourceKind::ALL {
            let value = self.get(kind).checked_add(rhs.get(kind)).ok_or(kind)?;
            result.set(kind, value);
        }
        Ok(result)
    }

    pub(crate) fn checked_sub(self, rhs: Self) -> Result<Self, ResourceKind> {
        let mut result = Self::ZERO;
        for kind in ResourceKind::ALL {
            let value = self.get(kind).checked_sub(rhs.get(kind)).ok_or(kind)?;
            result.set(kind, value);
        }
        Ok(result)
    }

    pub(crate) fn component_min(self, rhs: Self) -> Self {
        let mut result = Self::ZERO;
        for kind in ResourceKind::ALL {
            result.set(kind, self.get(kind).min(rhs.get(kind)));
        }
        result
    }
}

impl ResourceKind {
    pub(crate) const ALL: [Self; 13] = [
        Self::StorageBytes,
        Self::IngressBps,
        Self::EgressBps,
        Self::PacketsPerSecond,
        Self::CpuMillicores,
        Self::GpuMilliDevices,
        Self::RamBytes,
        Self::VramBytes,
        Self::Iops,
        Self::MilliWatts,
        Self::Processes,
        Self::Connections,
        Self::ConcurrencySlots,
    ];
}
