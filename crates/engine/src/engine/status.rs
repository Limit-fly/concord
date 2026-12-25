use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use concord_mesh::Mesh;
use tokio::sync::watch;

use super::{LifeTicket, Lifecycle};
use crate::faults::{Faults, ServiceFault};

#[derive(Clone, Default)]
pub struct Standing {
    pub lifetime: Option<LifeTicket>,
    pub initialized: bool,
    pub configured: bool,
    pub running: bool,
    pub faults: Vec<ServiceFault>,
}

/// What a host is told of the engine, for the engine and for a service that fails on its own.
pub(super) struct Status {
    life: Arc<Lifecycle>,
    mesh: Arc<Mesh>,
    configured: AtomicBool,
    pub(super) services: Faults,
    standing: watch::Sender<Standing>,
}

impl Status {
    pub(super) fn new(life: Arc<Lifecycle>, mesh: Arc<Mesh>) -> Arc<Self> {
        Arc::new(Self {
            life,
            mesh,
            configured: AtomicBool::new(false),
            services: Faults::default(),
            standing: watch::Sender::default(),
        })
    }

    pub(super) fn is_configured(&self) -> bool {
        self.configured.load(Ordering::SeqCst)
    }

    pub(super) fn set_configured(&self, configured: bool) {
        self.configured.store(configured, Ordering::SeqCst);
    }

    pub(super) fn faults(&self) -> Vec<ServiceFault> {
        let mut faults = self.services.list();
        faults.extend(self.mesh.error().map(ServiceFault::mesh));
        faults
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<Standing> {
        self.standing.subscribe()
    }

    pub(super) fn read(&self) -> Standing {
        Standing {
            lifetime: self.life.ticket().ok(),
            initialized: self.life.is_initialized(),
            configured: self.is_configured(),
            running: self.life.is_running(),
            faults: self.faults(),
        }
    }

    /// Reads under the channel's lock, so a reading never lands after a later one.
    pub(super) fn publish(&self) {
        self.standing
            .send_modify(|standing| *standing = self.read());
    }
}
