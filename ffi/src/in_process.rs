//! Relais **en mémoire** pour tester les liaisons (Kotlin) sans réseau : fonctionnalité Cargo
//! `in-process-relay`, désactivée par défaut et jamais activée dans une application (aucune connexion
//! réseau : le relais vit dans le processus de test). Voir docs/FEATURES.md.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pm_core::messenger::{RelayAddress, RelayLink};
use pm_proto::{AuthKey, Command, Response, SignedCommand};
use pm_relay::state::{Limits, RelayState};
use pm_wake::state::{WakeLimits, WakeState};

use crate::{MessengerError, PrivateMessenger, Result, now};
use zeroize::Zeroizing;

/// Relais partagé par les messageries d'un même test : un relais de messages et un relais de réveil
/// (les commandes de réveil vont au second, comme sur un relais distinct).
#[derive(uniffi::Object)]
pub struct InProcessRelay {
    messages: Arc<Mutex<RelayState>>,
    wake: Arc<Mutex<WakeState>>,
    /// Faux : toute requête échoue comme un relais injoignable (tests de panne réseau).
    reachable: Arc<AtomicBool>,
    /// Vrai : le prochain dépôt accepté est suivi d'un arrêt brutal simulé (tests de reprise).
    crash_after_send: Arc<AtomicBool>,
    /// Vrai : le prochain acquittement accepté est suivi d'un arrêt brutal simulé (M1).
    crash_after_ack: Arc<AtomicBool>,
    /// Boîtes tenues par les téléphones du test (mode direct), par adresse.
    doors: Doors,
}

type Doors = Arc<Mutex<std::collections::HashMap<String, Door>>>;

/// Boîte d'un téléphone et blobs déposés que son facteur n'a pas encore pris.
struct Door {
    entry: pm_courier::HostEntry,
    mail: std::collections::VecDeque<pm_proto::Blob>,
}

impl std::fmt::Debug for InProcessRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InProcessRelay")
    }
}

#[uniffi::export]
impl InProcessRelay {
    /// Relais neuf (preuve de travail réduite pour les tests).
    #[uniffi::constructor]
    pub fn new() -> Result<Arc<Self>> {
        let state = RelayState::new(Limits {
            pow_bits: 4,
            ..Limits::default()
        })
        .map_err(|_| MessengerError::Internal)?;
        let wake = WakeState::new(WakeLimits {
            pow_bits: 4,
            ..WakeLimits::default()
        })
        .map_err(|_| MessengerError::Internal)?;
        Ok(Arc::new(Self {
            messages: Arc::new(Mutex::new(state)),
            wake: Arc::new(Mutex::new(wake)),
            reachable: Arc::new(AtomicBool::new(true)),
            crash_after_send: Arc::new(AtomicBool::new(false)),
            crash_after_ack: Arc::new(AtomicBool::new(false)),
            doors: Doors::default(),
        }))
    }

    /// Rend le relais joignable ou injoignable : injoignable, chaque requête échoue avec une erreur
    /// réseau (tests : opérations hors ligne, red team RT-03).
    pub fn set_reachable(&self, reachable: bool) {
        self.reachable.store(reachable, Ordering::SeqCst);
    }

    /// Simule un arrêt brutal de l'application juste après le prochain dépôt (`SEND`) accepté par le
    /// relais : l'opération en cours est interrompue (déroulement de pile, rattrapable par le test)
    /// avant que la liaison n'enregistre l'état final. Tests de reprise après plantage (red team
    /// RT-11) ; fonctionnalité de test `in-process-relay` uniquement.
    pub fn crash_after_next_send(&self) {
        self.crash_after_send.store(true, Ordering::SeqCst);
    }

    /// Simule un arrêt brutal de l'application juste après le prochain acquittement d'un blob reçu
    /// (relève portant un accusé) : tests « aucun message perdu si l'application est tuée après la
    /// réception » (relecture indépendante, M1) ; fonctionnalité de test uniquement.
    pub fn crash_after_next_ack(&self) {
        self.crash_after_ack.store(true, Ordering::SeqCst);
    }

    /// Nombre de pushs vides que le relais de réveil enverrait dans l'heure (tests : vérifie qu'un
    /// message a bien déclenché un réveil, et un seul pour des messages proches).
    pub fn pushes_within_an_hour(&self) -> Result<u32> {
        let mut wake = self.wake.lock().map_err(|_| MessengerError::Internal)?;
        let start = now();
        let mut n = 0u32;
        for t in start..start.saturating_add(3600) {
            n = n.saturating_add(u32::try_from(wake.due(t).len()).unwrap_or(u32::MAX));
        }
        Ok(n)
    }
}

struct Link {
    messages: Arc<Mutex<RelayState>>,
    wake: Arc<Mutex<WakeState>>,
    reachable: Arc<AtomicBool>,
    crash_after_send: Arc<AtomicBool>,
    crash_after_ack: Arc<AtomicBool>,
}

/// Arrêt brutal simulé (voir [`InProcessRelay::crash_after_next_send`]).
#[derive(Debug)]
pub struct SimulatedCrash;

fn sign(
    command: Command,
    key: Option<&AuthKey>,
    nonce: &pm_proto::SessionNonce,
    bits: u8,
) -> pm_core::Result<SignedCommand> {
    let signed = match key {
        Some(k) => SignedCommand::sign(command, k, nonce),
        None => SignedCommand::unsigned(command),
    };
    if signed.needs_pow() {
        signed.solve_pow(nonce, bits).ok_or(pm_core::Error::Crypto)
    } else {
        Ok(signed)
    }
}

impl RelayLink for Link {
    fn request(
        &mut self,
        _relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> pm_core::Result<Response> {
        if !self.reachable.load(Ordering::SeqCst) {
            return Err(pm_core::Error::Network);
        }
        let is_wake = matches!(
            command,
            Command::WakeRegister { .. }
                | Command::Wake { .. }
                | Command::WakeTouch { .. }
                | Command::WakeDel { .. }
        );
        if is_wake {
            let mut state = self.wake.lock().map_err(|_| pm_core::Error::Network)?;
            let nonce = state.session_nonce();
            let signed = sign(command, key, &nonce, state.pow_bits())?;
            return Ok(state.handle(&signed, &nonce, now()));
        }
        let is_send = matches!(command, Command::Send { .. });
        let is_ack = matches!(command, Command::Recv { ack: Some(_), .. });
        let response = {
            let mut state = self.messages.lock().map_err(|_| pm_core::Error::Network)?;
            let nonce = state.session_nonce();
            let signed = sign(command, key, &nonce, state.pow_bits())?;
            state.handle(&signed, &nonce, now() / 3600)
        };
        if is_send
            && response == Response::Ok
            && self.crash_after_send.swap(false, Ordering::SeqCst)
        {
            std::panic::resume_unwind(Box::new(SimulatedCrash));
        }
        if is_ack && self.crash_after_ack.swap(false, Ordering::SeqCst) {
            std::panic::resume_unwind(Box::new(SimulatedCrash));
        }
        Ok(response)
    }
}

impl crate::courier::MessengerLink for Link {
    /// Lien direct de test : rien n'est différé, aucune table.
    fn set_table(&mut self, _table: pm_core::courier::Table) -> pm_core::Result<()> {
        Ok(())
    }
}

/// Réseau du facteur sur le relais en mémoire (tests du chemin principal → facteur → relais).
struct CourierNet {
    link: Link,
    tickets: std::collections::HashMap<u64, (Command, pm_proto::SessionNonce)>,
    next: u64,
    doors: Doors,
    /// Adresses tenues par ce téléphone.
    held: Vec<String>,
}

fn door_address(onion: &pm_courier::Seed) -> Option<RelayAddress> {
    let key = AuthKey::from_seed(&mut onion.expose().to_owned()).public();
    let name: String = key.iter().take(16).map(|b| format!("{b:02x}")).collect();
    RelayAddress::new(&format!("{name}.onion:5223")).ok()
}

/// Vrai si cette adresse est de la forme donnée par [`door_address`] : un téléphone, joignable ou non. Tout
/// autre nom, même en `.onion`, est un relais.
fn is_door(relay: &RelayAddress) -> bool {
    relay
        .as_str()
        .strip_suffix(".onion:5223")
        .is_some_and(|n| n.len() == 32 && n.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl CourierNet {
    fn doors(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, Door>> {
        self.doors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl pm_courier::Network for CourierNet {
    fn address(&mut self, onion: &pm_courier::Seed) -> Option<RelayAddress> {
        door_address(onion)
    }

    fn host(&mut self, boxes: &[pm_courier::HostEntry]) {
        let wanted: Vec<_> = boxes
            .iter()
            .filter_map(|b| Some((door_address(&b.onion)?.as_str().to_owned(), b)))
            .collect();
        let held = wanted.iter().map(|(a, _)| a.clone()).collect();
        let old = std::mem::replace(&mut self.held, held);
        let mut doors = self.doors();
        doors.retain(|a, _| !old.contains(a) || wanted.iter().any(|(w, _)| w == a));
        for (address, entry) in wanted {
            doors.entry(address).or_insert_with(|| Door {
                entry: entry.clone(),
                mail: std::collections::VecDeque::new(),
            });
        }
    }

    fn arrival(&mut self) -> Option<pm_courier::Arrival> {
        let held = self.held.clone();
        let mut doors = self.doors();
        held.iter().find_map(|a| {
            let door = doors.get_mut(a)?;
            Some(pm_courier::Arrival {
                recv_id: door.entry.recv_id,
                blob: door.mail.pop_front()?,
                ticket: 0,
            })
        })
    }

    fn request(
        &mut self,
        relay: &RelayAddress,
        command: Command,
        key: Option<&AuthKey>,
    ) -> std::result::Result<Response, pm_courier::Unreachable> {
        if is_door(relay) {
            // Téléphone d'un contact : joignable seulement s'il tient cette boîte.
            let mut doors = self.doors();
            let door = doors
                .get_mut(relay.as_str())
                .ok_or(pm_courier::Unreachable)?;
            return match command {
                Command::Send { send_id, blob }
                    if send_id == door.entry.send_id
                        && key.is_some_and(|k| k.public() == door.entry.sender_pub) =>
                {
                    door.mail.push_back(blob);
                    Ok(Response::Ok)
                }
                _ => Err(pm_courier::Unreachable),
            };
        }
        self.link
            .request(relay, command, key)
            .map_err(|_| pm_courier::Unreachable)
    }

    fn prepare(
        &mut self,
        _relay: &RelayAddress,
        command: &Command,
    ) -> std::result::Result<pm_courier::Prepared, pm_courier::Unreachable> {
        if !self.link.reachable.load(Ordering::SeqCst) {
            return Err(pm_courier::Unreachable);
        }
        let (nonce, pow_bits) = {
            let mut st = self
                .link
                .messages
                .lock()
                .map_err(|_| pm_courier::Unreachable)?;
            (st.session_nonce(), st.pow_bits())
        };
        self.next = self.next.wrapping_add(1);
        self.tickets.insert(self.next, (command.clone(), nonce));
        Ok(pm_courier::Prepared {
            ticket: self.next,
            nonce,
            pow_bits,
        })
    }

    fn submit(
        &mut self,
        ticket: u64,
        signed: &SignedCommand,
    ) -> std::result::Result<Response, pm_courier::Unreachable> {
        let (command, nonce) = self
            .tickets
            .remove(&ticket)
            .ok_or(pm_courier::Unreachable)?;
        if signed.command() != &command || !self.link.reachable.load(Ordering::SeqCst) {
            return Err(pm_courier::Unreachable);
        }
        let mut st = self
            .link
            .messages
            .lock()
            .map_err(|_| pm_courier::Unreachable)?;
        Ok(st.handle(signed, &nonce, now() / 3600))
    }
}

#[uniffi::export]
impl InProcessRelay {
    /// Facteur relié au relais en mémoire, avec son état enregistré éventuel (tests des liaisons :
    /// principal → facteur → relais).
    pub fn courier(&self, saved: Option<Vec<u8>>, now_ms: u64) -> Arc<crate::CourierService> {
        crate::CourierService::with_network(
            saved,
            now_ms,
            Box::new(CourierNet {
                link: *link(self),
                tickets: std::collections::HashMap::new(),
                next: 0,
                doors: Arc::clone(&self.doors),
                held: Vec::new(),
            }),
        )
    }
}

fn link(relay: &InProcessRelay) -> Box<Link> {
    Box::new(Link {
        messages: Arc::clone(&relay.messages),
        wake: Arc::clone(&relay.wake),
        reachable: Arc::clone(&relay.reachable),
        crash_after_send: Arc::clone(&relay.crash_after_send),
        crash_after_ack: Arc::clone(&relay.crash_after_ack),
    })
}

#[uniffi::export]
impl PrivateMessenger {
    /// Crée un coffre relié au relais en mémoire (tests des liaisons uniquement).
    #[uniffi::constructor]
    pub fn create_in_process(
        vault_dir: String,
        passphrase: Vec<u8>,
        device_secret: Vec<u8>,
        relay: Arc<InProcessRelay>,
    ) -> Result<Arc<Self>> {
        // Copies reçues de l'application : effacées à la sortie.
        let (passphrase, device_secret) =
            (Zeroizing::new(passphrase), Zeroizing::new(device_secret));
        let store = Self::create_vault(&vault_dir, &passphrase, &device_secret)?;
        Self::with_link(store, link(&relay))
    }

    /// Rouvre un coffre relié au relais en mémoire (tests des liaisons uniquement).
    #[uniffi::constructor]
    pub fn open_in_process(
        vault_dir: String,
        passphrase: Vec<u8>,
        device_secret: Vec<u8>,
        relay: Arc<InProcessRelay>,
    ) -> Result<Arc<Self>> {
        // Copies reçues de l'application : effacées à la sortie.
        let (passphrase, device_secret) =
            (Zeroizing::new(passphrase), Zeroizing::new(device_secret));
        let store = Self::open_vault(&vault_dir, &passphrase, &device_secret)?;
        Self::with_link(store, link(&relay))
    }
}
